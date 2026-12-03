# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: compatibility-api - drives the platform through the Compatibility API (Charter Article 8), whose paths, bodies and fields keep the earlier product's names; a line naming one of the platform's own routes is not covered
"""What a security review of acting, the audit chain, rate limits, uploads and service accounts found.

Written before the code. A test marked NOT_BUILT fails today for the reason its name gives, and the mark is strict: the
day the code does what the test says, the suite goes red until the mark comes off. A test with no mark passes today and
must go on passing: it is what stops a fix from going too far.

Read-only mode. An application's key acting for a person is refused while the site is read-only, whoever is named. A
person's exemption is for what that person does in person.

The audit chain. A checkpoint is a row in the database, so only its timestamp token, which the authority signed, is
evidence the database's owner cannot make. The verifier compares the chain with the newest checkpoint that carries a
token that checks out against the site's authority certificate.

Rate limits. A key has one allowance for each person it names, and its credential's own for everything else. A request
naming someone is checked against the credential's own first, before any work is done. One that passes every check counts
against the key and the person, and uses none of the credential's own. A ceiling across everyone a key names comes later,
with its number, so none applies yet.

Uploads. No byte reaches the store until the caller's right to attach to that record has been checked.

Service accounts. The account behind a key is a user and a membership, and each is a row in the audit log when made.

Adding a tag. Open to acting like the other writes on a record, and to nothing else.

What was assumed, because no specification says it yet. Each is a line to change here, with the reason, if the build
decides otherwise:
  * THE VERIFIER'S ANSWER CARRIES anchored_upto_id: the id the newest good timestamped checkpoint reaches, or None when
    nothing does. A row newer than it has no proof beyond the chain, and the answer has to be able to say so. The verify
    endpoint carries the same field.
  * first_bad_id IS SET WHEN THE COMPARISON FAILS, since a checkpoint of a failed run is recorded by that number. Which
    number it is, is left to the build.
  * WITH NO CHECKPOINT, OR NONE WITH A TOKEN, THE CHAIN STILL VERIFIES, and anchored_upto_id says None. A site with no
    timestamp authority cannot do better, and a new install has no checkpoint before its first night.
  * A TOKEN ONLY COUNTS WHEN THE SITE HOLDS THE AUTHORITY'S CERTIFICATE (ts_cert). Without it a token's signature proves
    only that somebody signed it.
  * audit_checkpoints REFUSES UPDATE, DELETE AND TRUNCATE AS audit_events DOES.
  * A SERVICE ACCOUNT'S ROWS USE THE CATEGORIES THE PEOPLE ROUTES USE: user.create and membership.add, with detail.userid.
  * PARTIAL WALKS (from, to) DO NOT COMPARE. They were never a statement about the whole chain.

Scratch databases only: one for this file from conftest, dropped when it finishes, and one more for each audit chain
test, because those damage the chain on purpose."""
import itertools
import json
import logging
import os
import sys

import pytest
from fastapi.testclient import TestClient

from oap import cli, db, settings as settings_mod
from oap.audit import verify as V
from oap.auth import apikeys
from oap.db import scratch
from oap.files import store as store_mod
from oap.main import create_app
from oap.worker import handlers, runner

from test_audit_chain import _append, _tamper
from test_charter_v11_gaps import _id, _rows, _top
from test_charter_v12_gaps import ACT_FOR, ACT_TEAM, CATALOG, ENTRIES, MAKE_KEY, READ_ONLY, VERIFY, Cast, _fingerprint, _person, _sign_in
from test_packages_api import HOST_KEYS, WANTED, approve, uploaded

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tsa_local import LocalTSA  # noqa: E402

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")
ITEMS = "/api/v2/items"
WRITES = ("api:entries.write", "api:items.write")
APPROVED_MESSAGE = "This application's approved permissions do not cover that."
NO_SUCH_ID = 2000000000
NOBODY = 2000000
_serial = itertools.count(1)


def _next(word):
    return "%s-%d" % (word, next(_serial))


class Players(Cast):
    """Cast, and two more. dora belongs to Team A and is an admin of Team B. Elsie is write-exempt. Both are signed in."""

    def __init__(self, client, cfg, pool, world):
        super().__init__(client, cfg, pool, world)
        self.dora = _person(pool, cfg, "dora", (self.a,))
        self.elsie = _person(pool, cfg, "elsie", (self.a,))
        with pool.tx() as tx:
            tx.run("INSERT INTO oap.memberships (user_id, team_id, is_admin) VALUES (:u, :t, true)", u=self.dora["id"], t=self.b)
            tx.run("UPDATE oap.users SET write_exempt = true WHERE id = ANY(CAST(:u AS int[]))", u=[self.elsie["id"], self.keeper["id"]])     # keeper makes keys in read-only tests
        self.cookies["dora"] = _sign_in(pool, cfg, self.dora["id"], self.a)
        self.cookies["elsie"] = _sign_in(pool, cfg, self.elsie["id"], self.a)
        Players.playing = self

    def uid(self, who):
        return {"dora": self.dora["id"], "elsie": self.elsie["id"]}.get(who) or super().uid(who)


@pytest.fixture(scope="module")
def cast(client, cfg, pool, world):
    return Players(client, cfg, pool, world)


def _key(pool, cfg, team, scope="site", permissions=WRITES):
    """An application's key with a scope and no package on the record, made as a site administrator makes one, so it goes
    on a live session under the server setting Cast turns on. What a package's key needs is in test_acting_reads.py."""
    key = Players.playing.make(scope, _next("review"), permissions)
    with pool.tx() as tx:
        tx.run("UPDATE oap.api_keys SET team_id = :t WHERE id = :k", t=team, k=key["id"])
    return key


def _set_read_only(pool, value):
    with pool.tx() as tx:
        tx.run("UPDATE oap.site_config SET value = :v WHERE name = 'read_only'", v=value)


@pytest.fixture
def read_only(pool):
    _set_read_only(pool, "1")
    yield
    _set_read_only(pool, "0")


def _blobs(cfg):
    return sum(len(names) for _d, _s, names in os.walk(cfg.files_root))


def _a_file():
    """Bytes nobody has sent before, since equal bytes are stored once."""
    return {"file": ("note.txt", _next("a small file").encode(), "text/plain")}


# ------------------------------------------------------------------------------ read-only mode, acted for an exempt person
def _create(client, h, eid):
    return client.post(ENTRIES, json={"title": "In read-only"}, headers=h)


def _change(client, h, eid):
    return client.patch("%s/%d" % (ENTRIES, eid), json={"rating": 2}, headers=h)


def _comment(client, h, eid):
    return client.post("%s/%d/comments" % (ENTRIES, eid), json={"comment": "In read-only"}, headers=h)


def _upload(client, h, eid):
    return client.post("%s/%d/uploads" % (ENTRIES, eid), files=_a_file(), headers=h)


ACTED_WRITES = (("create", _create), ("change", _change), ("comment", _comment), ("upload", _upload))


@pytest.mark.parametrize("scope", ("team", "site"))
@pytest.mark.parametrize("name, send", ACTED_WRITES, ids=[w[0] for w in ACTED_WRITES])
def test_an_exempt_person_is_refused_under_read_only_when_acted_for(client, cfg, pool, cast, read_only, scope, name, send):
    eid = _id(client.post(ENTRIES, json={"title": "Elsie's"}, headers=cast.elsie["h"]))
    h = cast.acting(_key(pool, cfg, cast.a, scope), "elsie")
    top, blobs = _top(pool), _blobs(cfg)
    r = send(client, h, eid)
    assert r.status_code == 403 and r.json()["message"] == READ_ONLY, r.text
    assert _top(pool) == top
    assert _blobs(cfg) == blobs


def test_the_same_person_still_writes_in_person_under_read_only(client, pool, cast, read_only):
    assert client.post(ENTRIES, json={"title": "Elsie's own key"}, headers=cast.elsie["h"]).status_code == 201
    assert cast.by_session("elsie", "POST", ENTRIES, json={"title": "Elsie's own session"}).status_code == 201


def test_acting_for_an_exempt_person_works_once_read_only_is_off(client, cfg, pool, cast):
    assert client.post(ENTRIES, json={"title": "Back on"}, headers=cast.acting(_key(pool, cfg, cast.a), "elsie")).status_code == 201


# ------------------------------------------------------------------------------ the audit chain and its checkpoints
class Chain:
    """A scratch site with rows on its chain, a sysadmin's key, a local timestamp authority and a second one nobody trusts."""

    def __init__(self, name, base_params, folder, capsys, tsa, stranger):
        self.tsa, self.stranger, self.capsys = tsa, stranger, capsys
        self.con = db.connect(scratch.params_for(base_params, name))
        self.tx = db.Tx(self.con)
        pepper_file = str(folder / "pepper")
        apikeys.make_pepper_file(pepper_file)
        self.cfg = settings_mod.Settings(database_url="postgresql:///%s" % name, api_key_pepper_file=pepper_file,
                                         files_root=str(folder / "files"), base_url="http://testserver", pool_size=2, rate_burst=0)
        from audit_copy_stand_in import Storage, place
        self.storage = Storage()
        self.cfg.audit_copy_place = place(self.storage)      # the outside copy is set up (#103 R72, R87)
        self.con.run("BEGIN")
        uid = self.tx.val("INSERT INTO oap.users (email, firstname, lastname, validated, is_sysadmin) "
                          "VALUES ('sys@example.com', 'Sys', 'Admin', true, true) RETURNING id")
        team = self.tx.val("INSERT INTO oap.teams (name) VALUES ('T') RETURNING id")
        self.tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (:u, :t)", u=uid, t=team)
        _kid, key = apikeys.create(self.tx, apikeys.read_pepper(pepper_file), uid, team, "sys", can_write=False)
        self.con.run("COMMIT")
        self.h = {"Authorization": key}
        self.setting("ts_url", tsa.url)
        self.setting("ts_cert", tsa.ca_pem)
        self.grow(6)
        self.pool = db.Pool(self.cfg.db_params(), size=2)

    def setting(self, name, value):
        self.tx.run("DELETE FROM oap.site_config WHERE name = :n", n=name)
        if value is not None:
            self.tx.run("INSERT INTO oap.site_config (name, value) VALUES (:n, :v)", n=name, v=value)

    def close(self):
        self.pool.close()
        self.con.close()

    def grow(self, n):
        for i in range(n):
            _append(self.con, i, _next("value"))

    def ids(self):
        return [r["id"] for r in self.tx.all("SELECT id FROM oap.audit_events ORDER BY id")]

    def night(self):
        """The nightly job, as the worker runs it."""
        ctx = runner.WorkerCtx(pool=self.pool, settings=self.cfg, store=store_mod.for_settings(self.cfg), log=logging.getLogger("oap.test"))
        return handlers.audit_verify(ctx, None)

    def stamped(self):
        """A night has passed: the head is checkpointed and timestamped, and the chain has grown past it."""
        done = self.night()
        assert done["ok"] and done["timestamped"]
        cp = self.tx.one("SELECT * FROM oap.audit_checkpoints ORDER BY id DESC LIMIT 1")
        self.grow(4)
        return cp

    def verifier(self):
        return V.verify(self.tx)

    def endpoint(self):
        with TestClient(create_app(self.cfg)) as client:
            return client.get(VERIFY, headers=self.h).json()

    def answers(self):
        """Every way a person can ask. Each must say the same."""
        self.capsys.readouterr()
        code = cli.audit_verify(self.cfg)
        said = json.loads(self.capsys.readouterr().out)
        assert (code == 0) == said["ok"]
        return {"verifier": self.verifier()["ok"], "endpoint": self.endpoint()["ok"], "command": said["ok"]}

    def cut_from(self, first):
        _tamper(self.con, "DELETE FROM oap.audit_events WHERE id >= :f", f=first)

    def rewrite_from(self, first):
        """What the database's owner can do: change a row, then recompute every hash from there, so the chain holds."""
        before = self.tx.one("SELECT hash FROM oap.audit_events WHERE id < :f ORDER BY id DESC LIMIT 1", f=first)
        prev = bytes(before["hash"]) if before else V.ZERO
        for r in self.tx.all("SELECT " + V._COLS + " FROM oap.audit_events WHERE id >= :f ORDER BY id", f=first):
            row = dict(r)
            row["new_value"] = "forged" if r["id"] == first else r["new_value"]
            mine = V.row_hash(prev, row)
            _tamper(self.con, "UPDATE oap.audit_events SET new_value = :v, prev_hash = :p, hash = :h WHERE id = :i",
                    v=row["new_value"], p=prev, h=mine, i=r["id"])
            prev = mine
        assert self.verifier()["last_hash"] == prev.hex()
        return prev

    def forge_checkpoint(self, cp, **columns):
        """What the database's owner can do to the checkpoint itself, whatever guards the table."""
        sets = ", ".join("%s = :%s" % (c, c) for c in columns)
        self.con.run("ALTER TABLE oap.audit_checkpoints DISABLE TRIGGER USER")
        try:
            self.con.run("UPDATE oap.audit_checkpoints SET " + sets + " WHERE id = :i", i=cp["id"], **columns)
        finally:
            self.con.run("ALTER TABLE oap.audit_checkpoints ENABLE TRIGGER USER")

    def head_row(self, upto):
        return bytes(self.tx.val("SELECT hash FROM oap.audit_events WHERE id = :i", i=upto))


_NOTHING_FOUND = {"verifier": True, "endpoint": True, "command": True}
_FOUND = {"verifier": False, "endpoint": False, "command": False}
_chain_no = itertools.count(1)


@pytest.fixture
def chain(base_params, tmp_path, capsys):
    with scratch.scratch(base_params, suffix="rm%d_%d" % (os.getpid(), next(_chain_no))) as name:
        with LocalTSA(str(tmp_path / "tsa")) as tsa, LocalTSA(str(tmp_path / "stranger")) as stranger:
            c = Chain(name, base_params, tmp_path, capsys, tsa, stranger)
            try:
                yield c
            finally:
                c.close()


def test_a_chain_that_only_grew_verifies_every_way_after_a_checkpoint(chain):
    chain.stamped()
    assert chain.answers() == _NOTHING_FOUND


def test_a_chain_with_no_checkpoint_verifies_every_way(chain):
    assert chain.answers() == _NOTHING_FOUND


def test_a_checkpoint_with_no_timestamp_blocks_nothing(chain):
    chain.setting("ts_url", None)
    assert chain.night()["ok"]
    chain.grow(2)
    assert chain.answers() == _NOTHING_FOUND


def test_the_answer_says_how_far_the_timestamp_reaches(chain):
    """Rows newer than the checkpoint have only the chain behind them. An answer of ok must not imply more."""
    assert chain.verifier()["anchored_upto_id"] is None
    cp = chain.stamped()
    res = chain.verifier()
    assert res["anchored_upto_id"] == cp["upto_id"] < res["last_id"]
    assert chain.endpoint()["anchored_upto_id"] == cp["upto_id"]


def test_a_plain_checkpoint_is_not_the_one_compared(chain):
    cp = chain.stamped()
    chain.setting("ts_url", None)
    assert chain.night()["ok"]
    assert chain.verifier()["anchored_upto_id"] == cp["upto_id"]


def test_a_token_counts_only_when_the_site_holds_the_authoritys_certificate(chain):
    chain.stamped()
    chain.setting("ts_cert", None)
    assert chain.verifier()["anchored_upto_id"] is None


@pytest.mark.parametrize("how", ("the-checkpointed-row-and-newer", "an-older-row-and-newer", "every-row"))
def test_cutting_the_newest_rows_is_found_every_way(chain, how):
    cp = chain.stamped()
    ids = chain.ids()
    chain.cut_from({"the-checkpointed-row-and-newer": cp["upto_id"], "an-older-row-and-newer": ids[2], "every-row": ids[0]}[how])
    assert chain.answers() == _FOUND


@pytest.mark.parametrize("start", ("the-checkpointed-row", "a-row-below-it", "the-first-row"))
def test_recomputing_the_chain_from_a_row_is_found_every_way(chain, start):
    cp = chain.stamped()
    ids = chain.ids()
    chain.rewrite_from({"the-checkpointed-row": cp["upto_id"], "a-row-below-it": ids[3], "the-first-row": ids[0]}[start])
    assert chain.answers() == _FOUND


def test_a_fresh_plain_checkpoint_does_not_cover_a_rewrite(chain):
    cp = chain.stamped()
    chain.rewrite_from(cp["upto_id"])
    res = chain.verifier()
    V.checkpoint(chain.tx, res, note_suffix="the forger's own")
    assert chain.answers() == _FOUND


def test_editing_the_checkpoint_to_match_a_rewrite_is_found(chain):
    """The token is over the old hash, so a hash changed beside it no longer matches what the authority signed."""
    cp = chain.stamped()
    chain.rewrite_from(cp["upto_id"])
    chain.forge_checkpoint(cp, upto_hash=chain.head_row(cp["upto_id"]))
    assert chain.answers() == _FOUND


def test_a_token_from_another_authority_is_found(chain):
    """Anybody can run an authority. Only the one whose certificate the site holds counts."""
    from oap.signing import tsa as tsa_mod
    cp = chain.stamped()
    chain.rewrite_from(cp["upto_id"])
    forged = chain.head_row(cp["upto_id"])
    token = tsa_mod.fetch(chain.stranger.url, forged, None, None, chain.stranger.ca_pem).response_der
    chain.forge_checkpoint(cp, upto_hash=forged, tsa_token=token)
    assert chain.answers() == _FOUND


def test_a_token_that_cannot_be_read_is_found(chain):
    cp = chain.stamped()
    chain.forge_checkpoint(cp, tsa_token=b"not a token")
    assert chain.answers() == _FOUND


def test_the_nightly_job_records_a_cut_chain_as_failed_and_never_as_verified(chain):
    cp = chain.stamped()
    chain.cut_from(cp["upto_id"])
    assert chain.night()["ok"] is False
    assert chain.tx.val("SELECT count(*) FROM oap.audit_checkpoints WHERE id > :i AND verified_ok", i=cp["id"]) == 0
    assert chain.tx.val("SELECT count(*) FROM oap.audit_checkpoints WHERE id > :i AND NOT verified_ok", i=cp["id"]) == 1
    assert chain.answers() == _FOUND               # and the failed night is not what the next run is compared with


@pytest.mark.parametrize("sql", ("UPDATE oap.audit_checkpoints SET verify_note = 'x'", "DELETE FROM oap.audit_checkpoints",
                                 "TRUNCATE oap.audit_checkpoints"), ids=("update", "delete", "truncate"))
def test_a_checkpoint_cannot_be_changed_or_removed(chain, sql):
    chain.stamped()
    with pytest.raises(Exception):
        chain.con.run(sql)


def test_a_failed_checkpoint_is_never_picked_even_with_a_token(chain):
    """A failed run is what a forger would like compared: it says whatever the chain says now."""
    cp = chain.stamped()
    chain.cut_from(cp["upto_id"])
    assert chain.night()["ok"] is False
    failed = chain.tx.one("SELECT * FROM oap.audit_checkpoints ORDER BY id DESC LIMIT 1")
    assert failed["id"] > cp["id"] and not failed["verified_ok"]
    from oap.signing import tsa as tsa_mod
    token = tsa_mod.fetch(chain.tsa.url, bytes(failed["upto_hash"]), None, None, chain.tsa.ca_pem).response_der
    chain.forge_checkpoint(failed, tsa_token=token)
    assert chain.answers() == _FOUND


def test_the_run_after_a_failure_compares_with_the_passing_checkpoint_before_it(chain):
    cp = chain.stamped()
    chain.rewrite_from(cp["upto_id"])
    assert chain.night()["ok"] is False
    assert chain.night()["ok"] is False
    assert chain.verifier().get("anchored_upto_id") in (None, cp["upto_id"])
    assert chain.answers() == _FOUND


def test_rows_newer_than_the_checkpoint_can_be_cut_and_the_answer_shows_how_far_it_reaches(chain):
    """The limit is accepted for the demonstration, and the answer must not imply more."""
    cp = chain.stamped()
    chain.cut_from(cp["upto_id"] + 2)
    assert chain.answers() == _NOTHING_FOUND
    assert chain.verifier()["anchored_upto_id"] == cp["upto_id"]


def test_every_way_of_asking_states_the_id_it_reaches(chain):
    cp = chain.stamped()
    chain.capsys.readouterr()
    cli.audit_verify(chain.cfg)
    assert json.loads(chain.capsys.readouterr().out)["anchored_upto_id"] == cp["upto_id"]
    assert chain.endpoint()["anchored_upto_id"] == cp["upto_id"]
    assert chain.night()["anchored_upto_id"] == cp["upto_id"]      # last: a night writes the next checkpoint, which later runs reach


def test_with_no_certificate_or_no_checkpoint_the_answer_says_nothing_anchors_it(chain):
    assert chain.verifier()["anchored_upto_id"] is None
    assert chain.endpoint()["anchored_upto_id"] is None
    chain.stamped()
    chain.setting("ts_cert", None)
    assert chain.answers() == _NOTHING_FOUND
    assert chain.endpoint()["anchored_upto_id"] is None


def test_a_partial_walk_is_not_compared(chain):
    cp = chain.stamped()
    assert V.verify(chain.tx, from_id=cp["upto_id"] + 1)["ok"]


# ------------------------------------------------------------------------------ one allowance, counted before any work
BURST = 3


@pytest.fixture
def stingy(cfg):
    """An application with an allowance of three, on a clock that stands still."""
    with TestClient(create_app(settings_mod.Settings(**{**cfg.__dict__, "rate_burst": BURST, "rate_sustained": 20}))) as client:
        limiter = client.app.state.limiter
        stopped = limiter.clock()
        limiter.clock = lambda: stopped
        yield client


def _named(key_h, person, team):
    return dict(key_h, **{ACT_FOR: str(person), ACT_TEAM: str(team)})


def _credentials(pool, cfg, world, cast):
    """Who asks past the allowance, and what spent it. A key naming someone it may is spent by refused requests, since a
    request that passes every check uses none of it."""
    key = _key(pool, cfg, cast.a)
    alice, nobody = _named(key["h"], world.users["alice"], cast.a), _named(key["h"], NOBODY, cast.a)
    own = _named(world.h("alice"), world.users["alice"], cast.a)
    gone = _named({"Authorization": "oap_1_" + "x" * 43}, world.users["alice"], cast.a)
    return {"a-key-naming-someone-it-may": (nobody, alice), "a-key-naming-nobody-real": (nobody, nobody),
            "a-persons-own-key": (own, own), "a-key-that-does-not-exist": (gone, gone)}


@pytest.mark.parametrize("who", ("a-key-naming-someone-it-may", "a-key-naming-nobody-real", "a-persons-own-key", "a-key-that-does-not-exist"))
def test_past_its_allowance_a_request_naming_someone_costs_the_server_nothing(stingy, pool, cfg, world, cast, monkeypatch, who):
    """Checking a key is the work that matters: on a key from before the migration it is bcrypt."""
    spent_by, h = _credentials(pool, cfg, world, cast)[who]
    for _ in range(BURST):
        stingy.post(ENTRIES, json={"title": "Within it"}, headers=spent_by)
    looked_at, real = [], apikeys.resolve
    monkeypatch.setattr(apikeys, "resolve", lambda *a, **k: looked_at.append(1) or real(*a, **k))
    top = _top(pool)
    r = stingy.post(ENTRIES, json={"title": "Past it"}, headers=h)
    assert r.status_code == 429, r.text
    assert int(r.headers["retry-after"]) >= 1
    assert _top(pool) == top
    assert looked_at == []


def test_one_busy_person_uses_up_nobody_elses_allowance(stingy, pool, cfg, cast):
    key = _key(pool, cfg, cast.a)
    busy = [stingy.post(ENTRIES, json={"title": "Busy"}, headers=cast.acting(key, "alice")).status_code for _ in range(BURST + 1)]
    assert busy == [201] * BURST + [429]
    assert stingy.post(ENTRIES, json={"title": "Waiting"}, headers=cast.acting(key, "bob")).status_code == 201


def test_no_ceiling_across_everyone_a_key_names_applies_yet(stingy, pool, cfg, cast):
    key = _key(pool, cfg, cast.a)
    people = ("alice", "bob", "dana", "keeper", "admin")
    codes = [stingy.post(ENTRIES, json={"title": "Many"}, headers=cast.acting(key, who)).status_code for who in people]
    assert codes == [201] * len(people)


def test_a_request_that_passes_uses_none_of_the_credentials_own_allowance(stingy, pool, cfg, cast):
    key = _key(pool, cfg, cast.a)
    plain = [stingy.get(ENTRIES, headers=key["h"]).status_code for _ in range(BURST - 1)]
    named = [stingy.post(ENTRIES, json={"title": "Apart"}, headers=cast.acting(key, "alice")).status_code for _ in range(BURST)]
    assert plain == [403] * (BURST - 1)            # a scope gives a key nothing when it names nobody, but it was counted
    assert named == [201] * BURST
    assert stingy.get(ENTRIES, headers=key["h"]).status_code == 403


def test_two_keys_are_counted_apart(stingy, pool, cfg, cast):
    first, second = _key(pool, cfg, cast.a), _key(pool, cfg, cast.a)
    for _ in range(BURST):
        stingy.post(ENTRIES, json={"title": "First"}, headers=cast.acting(first, "alice"))
    assert stingy.post(ENTRIES, json={"title": "Past it"}, headers=cast.acting(first, "alice")).status_code == 429
    assert stingy.post(ENTRIES, json={"title": "Second"}, headers=cast.acting(second, "alice")).status_code == 201


# ------------------------------------------------------------------------------ no bytes before the permission check
def _record(client, world, owner="alice", read=30, write=30, pool=None):
    eid = _id(client.post(ENTRIES, json={"title": _next("To attach to")}, headers=world.h(owner)))
    with pool.tx() as tx:
        tx.run("UPDATE oap.records SET canread_base = :r, canwrite_base = :w WHERE kind_id = 1 AND id = :i", r=read, w=write, i=eid)
    return eid


# (name, the caller's headers, the record's read and write bases, a record that exists, the answer)
def _who_may_not(world, cast, pool, cfg):
    return {"a-read-only-key": (world.h("alice_ro"), 30, 30, True, 403),
            "a-reader-who-cannot-write": (world.h("bob"), 30, 10, True, 403),
            "a-person-out-of-reach": (world.h("bea"), 10, 10, True, 403),     # exists, not readable: 403 as 2.x does (task 858)
            "a-team-scope-key-on-another-teams-record": (cast.acting(_key(pool, cfg, cast.b, "team"), "bea", cast.b), 40, 40, True, 404),
            "no-such-record": (world.h("alice"), 30, 30, False, 404)}


WHO_MAY_NOT = ("a-read-only-key", "a-reader-who-cannot-write", "a-person-out-of-reach", "no-such-record")


@pytest.mark.parametrize("who", WHO_MAY_NOT + ("a-team-scope-key-on-another-teams-record",))
def test_attaching_stores_no_bytes_for_someone_who_may_not(client, cfg, pool, world, cast, who):
    h, read, write, exists, status = _who_may_not(world, cast, pool, cfg)[who]
    eid = _record(client, world, read=read, write=write, pool=pool) if exists else NO_SUCH_ID
    blobs = _blobs(cfg)
    r = client.post("%s/%d/uploads" % (ENTRIES, eid), files=_a_file(), headers=h)
    assert r.status_code == status, r.text
    assert _blobs(cfg) == blobs


@pytest.mark.parametrize("who", WHO_MAY_NOT)
def test_replacing_stores_no_bytes_for_someone_who_may_not(client, cfg, pool, world, cast, who):
    h, read, write, exists, status = _who_may_not(world, cast, pool, cfg)[who]
    eid = _record(client, world, read=read, write=write, pool=pool) if exists else NO_SUCH_ID
    upload = 1
    if exists:
        made = client.post("%s/%d/uploads" % (ENTRIES, eid), files=_a_file(), headers=world.h("alice"))
        assert made.status_code == 201, made.text
        upload = int(made.headers["location"].rsplit("/", 1)[1])
    blobs = _blobs(cfg)
    r = client.post("%s/%d/uploads/%d" % (ENTRIES, eid, upload), files=_a_file(), data={"action": "replace"}, headers=h)
    assert r.status_code == status, r.text
    assert _blobs(cfg) == blobs


def test_someone_who_may_attach_stores_the_bytes_once(client, cfg, pool, world):
    eid = _record(client, world, pool=pool)
    url, blobs, same = "%s/%d/uploads" % (ENTRIES, eid), _blobs(cfg), _a_file()
    assert client.post(url, files=same, headers=world.h("alice")).status_code == 201
    assert _blobs(cfg) == blobs + 1
    assert client.post(url, files=same, headers=world.h("alice")).status_code == 201
    assert _blobs(cfg) == blobs + 1


# ------------------------------------------------------------------------------ a service account leaves a record
HOST_ACCOUNT = "host@oap-service.invalid"


def _says(rows, category, uid, team):
    return [r for r in rows if r["category"] == category and r["team_id"] == team and (r["detail"] or {}).get("userid") == uid]


def _account(pool, email):
    with pool.tx() as tx:
        return tx.val("SELECT id FROM oap.users WHERE email = :e", e=email)


def test_the_hosts_account_is_on_the_record_when_made_and_only_then(client, pool, world, cast):
    assert _account(pool, HOST_ACCOUNT) is None               # nothing else in this file makes one
    top = _top(pool)
    r = client.post(HOST_KEYS, json={"name": "first"}, headers=world.h("sys"))
    assert r.status_code == 201, r.text
    rows, uid, team = _rows(pool, "id > :t", t=top), _account(pool, HOST_ACCOUNT), world.teams["C"]
    assert len(_says(rows, "user.create", uid, team)) == 1
    assert len(_says(rows, "membership.add", uid, team)) == 1

    top = _top(pool)
    assert client.post(HOST_KEYS, json={"name": "second"}, headers=world.h("sys")).status_code == 201
    rows = _rows(pool, "id > :t", t=top)
    assert not _says(rows, "user.create", uid, team) and not _says(rows, "membership.add", uid, team)

    top = _top(pool)                                           # the same account, a new team: a membership and no user
    assert client.post(HOST_KEYS, json={"name": "third"}, headers=cast.keeper["h"]).status_code == 201
    rows = _rows(pool, "id > :t", t=top)
    assert not _says(rows, "user.create", uid, cast.a)
    assert len(_says(rows, "membership.add", uid, cast.a)) == 1


def test_an_applications_account_is_on_the_record_from_the_route_that_makes_a_key(client, pool, cast):
    app, top = _next("accountable"), _top(pool)
    r = client.post(MAKE_KEY, json={"app": app, "scope": "site", "name": "a key"}, headers=cast.keeper["h"])
    assert r.status_code == 201, r.text
    rows, uid = _rows(pool, "id > :t", t=top), _account(pool, "app-%s@oap-service.invalid" % app)
    assert len(_says(rows, "user.create", uid, cast.a)) == 1
    assert not _says(rows, "membership.add", uid, cast.a)          # it sits in no team


def test_an_applications_account_is_on_the_record_from_a_wanted_request(client, pool, world):
    app = _next("accountable")
    pkg = uploaded(client, world, app)
    assert approve(client, world, pkg).status_code == 200
    top = _top(pool)
    assert client.put("%s/%s" % (WANTED, app), json={"package_id": pkg["id"]}, headers=world.h("sys")).status_code == 200
    rows, uid = _rows(pool, "id > :t", t=top), _account(pool, "app-%s@oap-service.invalid" % app)
    assert len(_says(rows, "user.create", uid, world.teams["C"])) == 1
    assert not _says(rows, "membership.add", uid, world.teams["C"])          # it sits in no team


# ------------------------------------------------------------------------------ adding a tag, acting
def _add_tag(client, h, eid, tag, path=ENTRIES):
    return client.post("%s/%d/tags" % (path, eid), json={"tag": tag}, headers=h)


def _tag_names(client, h, eid, path=ENTRIES):
    return [t["tag"] for t in client.get("%s/%d/tags" % (path, eid), headers=h).json()]


def _entry_of(method, path):
    if not os.path.exists(CATALOG):
        pytest.skip("a published copy: the endpoint catalog is not part of it")
    with open(CATALOG, encoding="utf-8") as fh:
        return next(e for e in json.load(fh) if (e["method"], e["path"]) == (method, path))


def test_the_catalog_opens_adding_a_tag_to_acting():
    assert _entry_of("POST", "/api/v2/{kind}/{id}/tags")["act_for"] is True


def test_the_catalog_leaves_removing_a_tag_closed():
    assert _entry_of("DELETE", "/api/v2/{kind}/{id}/tags/{tag_id}").get("act_for") is not True


def test_removing_a_tag_stays_closed_to_acting(client, cfg, pool, world, cast):
    eid = _id(client.post(ENTRIES, json={"title": _next("Tagged")}, headers=world.h("alice")))
    assert _add_tag(client, world.h("alice"), eid, "stays").status_code == 201
    tag_id = client.get("%s/%d/tags" % (ENTRIES, eid), headers=world.h("alice")).json()[0]["tag_id"]
    h = cast.acting(_key(pool, cfg, cast.a), "alice")
    top = _top(pool)
    r = client.delete("%s/%d/tags/%d" % (ENTRIES, eid, tag_id), headers=h)
    assert r.status_code == 403, r.text
    assert _top(pool) == top


@pytest.mark.parametrize("scope", ("team", "site"))
@pytest.mark.parametrize("path, permission", ((ENTRIES, "api:entries.write"), (ITEMS, "api:items.write")), ids=("entry", "item"))
def test_a_tag_goes_on_as_the_person(client, cfg, pool, world, cast, scope, path, permission):
    key = _key(pool, cfg, cast.a, scope, (permission,))
    eid = _id(client.post(path, json={"title": _next("To tag")}, headers=world.h("alice")))
    top, tag = _top(pool), _next("tagged")
    r = _add_tag(client, cast.acting(key, "alice"), eid, tag, path)
    assert r.status_code == 201, r.text
    assert tag in _tag_names(client, world.h("alice"), eid, path)
    rows = [x for x in _rows(pool, "id > :t", t=top) if x["category"] == "tag.add"]
    assert [(x["actor_kind"], x["actor_user_id"], x["api_key_id"], x["application"], x["team_id"], x["new_value"]) for x in rows] == [
        ("apikey", world.users["alice"], key["id"], key["app"], cast.a, tag)]


def test_the_answer_equals_the_persons_own_when_the_person_cannot_write(client, cfg, pool, world, cast):
    eid = _record(client, world, read=30, write=10, pool=pool)
    url = "%s/%d/tags" % (ENTRIES, eid)
    by_session = cast.by_session("bob", "POST", url, json={"tag": "not hers"})
    key = _key(pool, cfg, cast.a)
    top = _top(pool)
    acted = _add_tag(client, cast.acting(key, "bob"), eid, "not hers")
    assert (acted.status_code, acted.json()["message"]) == (by_session.status_code, by_session.json()["message"])
    assert _top(pool) == top


@pytest.mark.parametrize("held, allowed", ((("api:entries.write",), True), (("api:items.write",), False), (("api:entries.read",), False)),
                         ids=("the-permission", "another-kinds", "the-read-only-one"))
def test_adding_a_tag_needs_the_applications_permission(client, cfg, pool, world, cast, held, allowed):
    eid = _id(client.post(ENTRIES, json={"title": _next("To tag")}, headers=world.h("alice")))
    key = _key(pool, cfg, cast.a, "site", held)
    top = _top(pool)
    r = _add_tag(client, cast.acting(key, "alice"), eid, _next("permitted"))
    if allowed:
        assert r.status_code == 201, r.text
    else:
        assert r.status_code == 403 and r.json()["message"] == APPROVED_MESSAGE, r.text
        assert _top(pool) == top


# Each way a person reaches a Team B record: (name, who, base to read and write, how its list names them)
WAYS_IN = (("owner", "dana", 10, None), ("member", "dana", 30, None), ("team-admin", "dora", 20, None), ("every-connected-user", "dana", 40, None),
           ("anyone-with-the-link", "dana", 50, None), ("person-listed", "dana", 10, "u"), ("team-listed", "dana", 10, "t"), ("group-listed", "dana", 10, "g"))


def _in_team_b(client, pool, world, cast, way):
    name, who, base, listed = way
    uid = cast.uid(who)
    eid = _id(client.post(ENTRIES, json={"title": _next("Team B's")}, headers=world.h("bea")))
    with pool.tx() as tx:
        rid = tx.val("UPDATE oap.records SET canread_base = :b, canwrite_base = :b, owner_id = coalesce(:o, owner_id) "
                     "WHERE kind_id = 1 AND id = :i RETURNING rid", b=base, o=uid if name == "owner" else None, i=eid)
        pid = {"u": uid, "t": cast.b}.get(listed)
        if listed == "g":
            pid = tx.val("INSERT INTO oap.team_groups (team_id, name) VALUES (:t, :n) RETURNING id", t=cast.b, n=_next("group"))
            tx.run("INSERT INTO oap.team_group_members (group_id, user_id) VALUES (:g, :u)", g=pid, u=uid)
        for right in ("r", "w") if listed else ():
            tx.run("INSERT INTO oap.record_access (rid, access_right, principal, principal_id) VALUES (:rid, :a, :k, :p)",
                   rid=rid, a=right, k=listed, p=pid)
    return who, eid


@pytest.mark.parametrize("way", WAYS_IN, ids=[w[0] for w in WAYS_IN])
def test_a_team_scope_key_cannot_tag_another_teams_record(client, cfg, pool, world, cast, way):
    who, eid = _in_team_b(client, pool, world, cast, way)
    assert cast.by_session(who, "GET", "%s/%d" % (ENTRIES, eid)).status_code == 200    # the person does reach it: the way in is real
    h = cast.acting(_key(pool, cfg, cast.a, "team"), who)
    top = _top(pool)
    r = _add_tag(client, h, eid, "from the wrong team")
    assert r.status_code == 404, r.text
    assert _fingerprint(r) == _fingerprint(_add_tag(client, h, NO_SUCH_ID, "from the wrong team"))
    assert _top(pool) == top
    with pool.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.record_tags t JOIN oap.records r ON r.rid = t.rid WHERE r.kind_id = 1 AND r.id = :i", i=eid) == 0


def test_a_site_scope_key_tags_where_the_person_can_and_the_tag_is_the_records_teams(client, cfg, pool, world, cast):
    who, eid = _in_team_b(client, pool, world, cast, WAYS_IN[1])
    key, top, tag = _key(pool, cfg, cast.a, "site"), _top(pool), _next("in team b")
    assert _add_tag(client, cast.acting(key, who), eid, tag).status_code == 201
    with pool.tx() as tx:
        assert tx.val("SELECT team_id FROM oap.tags WHERE tag = :t", t=tag) == cast.b
    assert {x["team_id"] for x in _rows(pool, "id > :t AND category = 'tag.add'", t=top)} == {cast.b}


def _team_tags_only_for_admins(pool, team, on):
    with pool.tx() as tx:
        tx.run("UPDATE oap.teams SET user_create_tag = :v WHERE id = :t", v=not on, t=team)


@pytest.fixture
def admins_make_tags(pool, cast):
    _team_tags_only_for_admins(pool, cast.a, True)
    yield
    _team_tags_only_for_admins(pool, cast.a, False)


def test_a_team_that_keeps_new_tags_to_admins_keeps_them_from_an_acted_request(client, cfg, pool, world, cast, admins_make_tags):
    eid = _id(client.post(ENTRIES, json={"title": _next("To tag")}, headers=world.h("alice")))
    key = _key(pool, cfg, cast.a)
    top = _top(pool)
    r = _add_tag(client, cast.acting(key, "alice"), eid, _next("new to the team"))
    assert r.status_code == 403 and r.json()["message"] == "Only team admins can create new tags in this team.", r.text
    assert _top(pool) == top
    assert _add_tag(client, cast.acting(key, "admin"), eid, _next("an admin's")).status_code == 201


def test_a_team_admin_elsewhere_makes_no_new_tag_here(client, cfg, pool, world, cast, admins_make_tags):
    """dora is an admin of Team B. Acting in Team A she is a member, so Team A's rule holds."""
    eid = _record(client, world, read=30, write=30, pool=pool)
    r = _add_tag(client, cast.acting(_key(pool, cfg, cast.a, "team"), "dora"), eid, _next("not hers to make"))
    assert r.status_code == 403 and r.json()["message"] == "Only team admins can create new tags in this team.", r.text


def test_adding_a_tag_answers_read_only_for_the_person_named(client, cfg, pool, world, cast, read_only):
    eid = _id(client.post(ENTRIES, json={"title": _next("To tag")}, headers=cast.elsie["h"]))
    key = _key(pool, cfg, cast.a)
    top = _top(pool)
    r = _add_tag(client, cast.acting(key, "alice"), eid, "in read-only")
    assert r.status_code == 403 and r.json()["message"] == READ_ONLY, r.text
    assert _top(pool) == top
