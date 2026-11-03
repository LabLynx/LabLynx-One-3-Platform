# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
# oap-vocabulary: elab-facing - tests the reader of eLabFTW 2.x's tables and their mapping, in eLabFTW's words (Charter 7.5)
"""The 2.x to 3.x migration tool and sync phase A.

A small 2.x stand-in (SQLite with MySQL's CRC32, BIT_XOR and ISNULL added, behind the same Source
class the real run uses) is migrated into a scratch LabLynx OAP database of its own, then changed and
synced. Checked here: the mapping names all 84 eLabFTW tables exactly as mapping.json does; ids,
authors and times are kept (DATETIME from US Central, both sides of a daylight-saving change);
the reconciliation finds no difference; a second run writes nothing and reports the same result;
3.x-only ids start at the floor; a sync cycle carries an edit, a new row and a removal, records
the lag, overwrites a 3.x edit with the 2.x version and reports it, and leaves 3.x-only rows
alone; the source refuses an account that can write.
"""
import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import zlib

import pytest

from oap import db, settings as settings_mod
from oap.db import scratch
from oap.files import store as store_mod
from oap.sync import apply as A, canon, detect as D, engine as E, mapping as M, source as S
from oap.sync.files import Files

NOT_BUILT = pytest.mark.xfail(strict=True, reason="not built yet")

HERE = os.path.dirname(os.path.abspath(__file__))
MAPPING = os.path.join(os.path.dirname(os.path.dirname(HERE)), "docs", "design", "mapping.json")
UTC = dt.timezone.utc

# --------------------------------------------------------------------------- the 2.x stand-in
TABLES = {
    "users": [("userid", "integer"), ("email", "text"), ("firstname", "text"), ("lastname", "text"),
              ("is_sysadmin", "integer"), ("validated", "integer"), ("created_at", "timestamp"),
              ("last_login", "timestamp"), ("password_hash", "text"), ("lang", "text"), ("limit_nb", "integer")],
    "teams": [("id", "integer"), ("name", "text"), ("created_at", "timestamp"), ("visible", "integer")],
    "users2teams": [("users_id", "integer"), ("teams_id", "integer"), ("is_owner", "integer"),
                    ("is_admin", "integer"), ("is_archived", "integer")],
    "experiments_categories": [("id", "integer"), ("team", "integer"), ("created_at", "timestamp"),
                               ("modified_at", "timestamp"), ("title", "text"), ("color", "text"),
                               ("is_private", "integer"), ("ordering", "integer"), ("state", "integer")],
    "experiments": [("id", "integer"), ("team", "integer"), ("title", "text"), ("date", "date"), ("body", "text"),
                    ("category", "integer"), ("status", "integer"), ("rating", "integer"), ("userid", "integer"),
                    ("elabid", "text"), ("locked", "integer"), ("canread_base", "integer"),
                    ("canwrite_base", "integer"), ("canread", "text"), ("canwrite", "text"),
                    ("content_type", "integer"), ("created_at", "timestamp"), ("modified_at", "timestamp"),
                    ("lastchangeby", "integer"), ("metadata", "text"), ("state", "integer")],
    "experiments_templates": [("id", "integer"), ("team", "integer"), ("title", "text"), ("body", "text"),
                              ("userid", "integer"), ("elabid", "text"), ("canread_base", "integer"),
                              ("canwrite_base", "integer"), ("canread_target_base", "integer"),
                              ("canread_target", "text"), ("created_at", "timestamp"), ("modified_at", "timestamp"),
                              ("state", "integer"), ("ordering", "integer")],
    "items": [("id", "integer"), ("team", "integer"), ("title", "text"), ("body", "text"), ("userid", "integer"),
              ("elabid", "text"), ("canread_base", "integer"), ("canwrite_base", "integer"),
              ("canbook_base", "integer"), ("canbook", "text"), ("is_bookable", "integer"),
              ("book_max_minutes", "integer"), ("created_at", "timestamp"), ("modified_at", "timestamp"),
              ("state", "integer"), ("available", "integer")],
    "experiments_comments": [("id", "integer"), ("created_at", "timestamp"), ("modified_at", "timestamp"),
                             ("item_id", "integer"), ("comment", "text"), ("userid", "integer"),
                             ("immutable", "integer")],
    "tags": [("id", "integer"), ("team", "integer"), ("tag", "text")],
    "tags2entity": [("id", "integer"), ("item_id", "integer"), ("tag_id", "integer"), ("item_type", "text")],
    "experiments2items": [("item_id", "integer"), ("link_id", "integer")],
    "experiments_changelog": [("id", "integer"), ("entity_id", "integer"), ("users_id", "integer"),
                              ("created_at", "timestamp"), ("modified_at", "timestamp"), ("target", "text"),
                              ("content", "text")],
    "team_events": [("id", "integer"), ("team", "integer"), ("item", "integer"), ("start", "timestamp"),
                    ("end", "timestamp"), ("title", "text"), ("userid", "integer"), ("experiment", "integer"),
                    ("item_link", "integer"), ("created_at", "timestamp"), ("modified_at", "timestamp")],
    "uploads": [("id", "integer"), ("real_name", "text"), ("long_name", "text"), ("comment", "text"),
                ("item_id", "integer"), ("userid", "integer"), ("type", "text"), ("created_at", "timestamp"),
                ("hash", "text"), ("hash_algorithm", "text"), ("storage", "integer"), ("filesize", "integer"),
                ("state", "integer"), ("immutable", "integer")],
}
DATETIME_COLS = {"team_events": {"start", "end"}, "users": {"last_login"}}
_DT = re.compile(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(\.\d+)?$")
sqlite3.register_converter("timestamp", lambda b: dt.datetime.fromisoformat(b.decode()))
sqlite3.register_converter("date", lambda b: dt.date.fromisoformat(b.decode()))
sqlite3.register_adapter(dt.datetime, lambda d: d.replace(tzinfo=None).isoformat(" "))
FILE_BYTES = b"hello from 2.x\n"
NO_BYTES = "file bytes not readable: no read-only access to the 2.x upload directory (Dev/Ops)"


def _seed():
    acl = json.dumps({"teams": [], "users": [3], "teamgroups": []})
    return {
        "users": [(1, "ada@example.com", "Ada", "One", 1, 1, "2025-01-02 03:04:05", "2026-03-08 01:30:00", "secret",
                   "en_GB", 15),
                  (2, "ben@example.com", "Ben", "Two", 0, 1, "2025-01-02 03:04:05", None, "secret", "en_GB", 15),
                  (3, "cy@example.com", "Cy", "Three", 0, 1, "2025-01-02 03:04:05", None, None, "en_GB", 15)],
        "teams": [(1, "Home", "2025-01-01 00:00:00", 1), (5, "Lab Five", "2025-01-01 00:00:00", 1)],
        "users2teams": [(1, 1, 1, 1, 0), (2, 5, 0, 0, 0), (3, 5, 0, 1, 0)],
        "experiments_categories": [(4, 5, "2025-01-01 00:00:00", "2025-01-01 00:00:00", "Assay", "#29aeb9", 0, 1, 1)],
        "experiments": [
            (7, 5, "First", "2026-01-05", "<p>Body one</p>", 4, None, 3, 2, "20260105-" + "a" * 40, 0, 30, 20, acl,
             "{}", 1, "2026-01-05 10:00:00", "2026-01-05 11:00:00", 2, '{"extra_fields": {"pH": {"value": "7"}}}', 1),
            (9, 5, "Deleted one", None, None, 99, None, 0, 3, "20260106-" + "b" * 40, 1, 30, 20, "{}", "{}", 2,
             "2026-01-06 10:00:00", "2026-01-06 10:00:00", 3, None, 3)],
        "experiments_templates": [(2, 5, "Template", "<p>t</p>", 2, None, 30, 20, 10, '{"teams": [5]}',
                                   "2025-12-01 00:00:00", "2025-12-01 00:00:00", 1, 0)],
        "items": [(3, 5, "Microscope", "", 2, "20250101-" + "c" * 40, 30, 20, 30, '{"users": [1]}', 1, 120,
                   "2025-01-01 00:00:00", "2025-01-01 00:00:00", 1, 1)],
        "experiments_comments": [(11, "2026-01-05 12:00:00", "2026-01-05 12:00:00", 7, "Looks good", 3, 0),
                                 (12, "2026-01-05 12:00:00", "2026-01-05 12:00:00", 999, "orphan", 3, 0)],
        "tags": [(21, 5, "buffer"), (22, 5, "urgent")],
        "tags2entity": [(1, 7, 21, "experiments"), (2, 7, 22, "experiments")],
        "experiments2items": [(7, 3)],
        "experiments_changelog": [(31, 7, 2, "2026-01-05 10:00:00", "2026-01-05 10:00:00", "title", "Draft"),
                                  (32, 7, 2, "2026-01-05 11:00:00", "2026-01-05 11:00:00", "title", "First")],
        "team_events": [(41, 5, 3, "2026-03-08 01:30:00", "2026-03-08 03:30:00", "Across DST", 2, 7, None,
                         "2026-03-01 00:00:00", "2026-03-01 00:00:00"),
                        (42, 5, 3, "2026-07-01 10:00:00", "2026-07-01 11:00:00", "Summer", 3, None, None,
                         "2026-03-01 00:00:00", "2026-03-01 00:00:00")],
        "uploads": [(51, "notes.txt", "ab/abcd-1.txt", None, 7, 2, "experiments", "2026-01-05 10:30:00",
                     hashlib.sha256(FILE_BYTES).hexdigest(), "sha256", 1, len(FILE_BYTES), 1, 0),
                    (52, "missing.bin", "cd/cdef-2.bin", None, 7, 2, "experiments", "2026-01-05 10:30:00",
                     "00" * 32, "sha256", 1, 10, 1, 0)],
    }


class _Cur:
    def __init__(self, cur):
        self.cur = cur

    def execute(self, sql, args=()):
        self.cur.execute(sql.replace("%s", "?").replace("ISNULL(", "IS_NULL("), tuple(args or ()))

    @property
    def description(self):
        return self.cur.description

    def _conv(self, row):
        return tuple(dt.datetime.fromisoformat(v) if isinstance(v, str) and _DT.match(v) else v for v in row)

    def fetchall(self):
        return [self._conv(r) for r in self.cur.fetchall()]

    def fetchone(self):
        r = self.cur.fetchone()
        return None if r is None else self._conv(r)

    def close(self):
        self.cur.close()


class _Con:
    def __init__(self, con):
        self.con = con

    def cursor(self):
        return _Cur(self.con.cursor())

    def close(self):
        self.con.close()


class _BitXor:
    def __init__(self):
        self.v = 0

    def step(self, x):
        if x is not None:
            self.v ^= int(x)

    def finalize(self):
        return self.v


class FakeSource(S.Source):
    """The real Source over SQLite: same reads, same conversions."""

    def __init__(self, grants=("GRANT SELECT ON `elabftw`.* TO `eln_ro`@`%`",)):
        super().__init__()
        self._grants = list(grants)
        raw = sqlite3.connect(":memory:", detect_types=sqlite3.PARSE_DECLTYPES)
        raw.create_function("CRC32", 1, lambda s: zlib.crc32(str(s).encode()) if s is not None else None)
        raw.create_function("IS_NULL", 1, lambda v: 1 if v is None else 0)       # ISNULL is an SQLite keyword
        raw.create_aggregate("BIT_XOR", 1, _BitXor)
        for t, cols in TABLES.items():
            raw.execute("CREATE TABLE `%s` (%s)" % (t, ", ".join("`%s` %s" % (c, ty) for c, ty in cols)))
        for t, rows in _seed().items():
            raw.executemany("INSERT INTO `%s` VALUES (%s)" % (t, ", ".join("?" for _ in TABLES[t])), rows)
        raw.commit()
        self.raw = raw
        self.database = "fake"

    def open(self):
        self.con = _Con(self.raw)
        self._session()
        return self

    def _session(self):
        self.grants = list(self._grants)
        for g in self.grants:
            if S._WRITE_GRANTS.search(g.upper()):
                raise S.SourceError("refused: the 2.x account can do more than SELECT")
        self.columns = {t: [c for c, _ in cols] for t, cols in TABLES.items()}
        self.datetime_cols = dict(DATETIME_COLS)

    def ping(self):
        pass

    def close(self):
        pass

    def checksums(self, tables):
        out = {}
        for t in tables:
            rows = self.raw.execute("SELECT * FROM `%s`" % t).fetchall()
            out[t] = {"checksum": zlib.crc32(repr(sorted(map(repr, rows))).encode()), "rows": len(rows)}
        return out

    def write(self, sql, *args):
        """Changes made by the test, standing in for a person using 2.x."""
        self.raw.execute(sql, args)
        self.raw.commit()


# --------------------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def mig(base_params, tmp_path_factory):
    with scratch.scratch(base_params, suffix="t%d_m2x" % os.getpid()) as name:
        t = tmp_path_factory.mktemp("m2x")
        updir = t / "uploads"
        (updir / "ab").mkdir(parents=True)
        (updir / "ab" / "abcd-1.txt").write_bytes(FILE_BYTES)
        cfg = settings_mod.Settings(database_url="postgresql:///%s" % name, files_root=str(t / "files"),
                                    secret_key_file=str(t / "no-secret.key"), pool_size=2)
        src = FakeSource().open()
        files = Files(store_mod.for_settings(cfg), source_dir=str(updir))
        eng = E.Engine(cfg, src, files, floor=10_000_000, quiet=True)
        first = eng.migrate_full(trigger="cli")
        yield {"eng": eng, "src": src, "cfg": cfg, "first": first, "pool": eng.pool}
        eng.close()


def _one(pool, sql, **kw):
    with pool.tx() as tx:
        return tx.one(sql, **kw)


# ------------------------------------------------------------------------------------ tests
def test_mapping_names_every_table_once_as_mapping_json_does():
    with open(MAPPING, encoding="utf-8") as fh:
        design = json.load(fh)
    assert len(design) == 84
    assert set(design) == set(M.TABLES)
    code = M.classification()
    for t, (state, _target, _why) in design.items():
        assert code[t][0] == state, t
    assert len(M.SPECS) == len(M.CARRIED) == len(set(sp.src for sp in M.SPECS))


def test_canonical_form_is_stable_across_types():
    a = {"t": dt.datetime(2026, 1, 1, 6, 0, tzinfo=UTC), "d": dt.date(2026, 1, 1), "n": __import__("decimal").Decimal("1.50"),
         "j": {"b": 1, "a": [1, 2]}, "x": b"\x01"}
    b = {"x": b"\x01", "j": {"a": [1, 2], "b": 1}, "n": 1.5, "d": dt.date(2026, 1, 1),
         "t": dt.datetime(2026, 1, 1, 0, 0, tzinfo=dt.timezone(dt.timedelta(hours=-6)))}
    assert canon.digest(a) == canon.digest(b)
    assert canon.diff({"a": 1, "b": 2}, {"a": 1, "b": 3}) == ["b"]


def test_source_refuses_an_account_that_can_write():
    with pytest.raises(S.SourceError):
        FakeSource(grants=("GRANT SELECT, INSERT ON `elabftw`.* TO `x`@`%`",)).open()


def test_source_refuses_the_read_write_env_file(tmp_path, monkeypatch):
    rw = tmp_path / "rw.env"
    rw.write_text("ELN_DB_HOST=h\nELN_DB_USER=u\nELN_DB_PASS=p\nELN_DB_NAME=n\n")
    monkeypatch.setenv("ELN_DB_RW_ENV", str(rw))
    with pytest.raises(S.SourceError):
        S.credentials(str(rw))


SOURCE_VARS = ("OAP_SOURCE_DB_ENV", "OAP_SOURCE_UPLOADS_DIR", "OAP_SOURCE_API_BASE", "OAP_SOURCE_API_KEY_ENV")


def _settings_file(tmp_path, monkeypatch):
    """A settings file naming every 2.x source, and an environment naming none, as in a hand-run copy."""
    for k in SOURCE_VARS:
        monkeypatch.delenv(k, raising=False)
    updir = tmp_path / "uploads"
    updir.mkdir()
    (tmp_path / "ro.env").write_text("ELN_DB_HOST=h\nELN_DB_USER=u\nELN_DB_PASS=p\nELN_DB_NAME=n\n")
    envfile = tmp_path / "oap.env"
    envfile.write_text("OAP_FILES_ROOT=%s\nOAP_SOURCE_DB_ENV=%s\nOAP_SOURCE_UPLOADS_DIR=%s\n"
                       "OAP_SOURCE_API_BASE=https://elab.invalid/api/v2/\nOAP_SOURCE_API_KEY_ENV=TEST_ELAB_KEY\n"
                       % (tmp_path / "files", tmp_path / "ro.env", updir))
    monkeypatch.setenv("OAP_ENV_FILE", str(envfile))
    monkeypatch.setenv("TEST_ELAB_KEY", "k")
    return envfile, updir


def test_a_hand_run_finds_every_2x_source_through_the_settings_file(tmp_path, monkeypatch):
    envfile, updir = _settings_file(tmp_path, monkeypatch)
    cfg = settings_mod.load(str(envfile))
    f = Files.from_settings(None, cfg)
    assert f.source_dir == str(updir)
    assert f.describe()["dir"] is True and f.describe()["api"] is True
    assert f.api_base == "https://elab.invalid/api/v2"
    assert S.credentials(cfg.source_db_env)["user"] == "u"
    # --no-api-files turns the API off, and the folder stays
    off = Files.from_settings(None, cfg, use_api=False)
    assert off.source_dir == str(updir) and off.describe()["api"] is False


def test_the_environment_overrides_the_settings_file_for_a_2x_source(tmp_path, monkeypatch):
    envfile, _ = _settings_file(tmp_path, monkeypatch)
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.setenv("OAP_SOURCE_UPLOADS_DIR", str(other))
    assert Files.from_settings(None, settings_mod.load(str(envfile))).source_dir == str(other)


def test_the_command_line_run_reads_its_2x_sources_from_the_settings_file(tmp_path, monkeypatch, capsys):
    """The route the fault took: the command line, with OAP_ENV_FILE set and nothing else."""
    from oap.sync import run as run_mod
    _, updir = _settings_file(tmp_path, monkeypatch)
    seen = {}

    class Src:
        def __init__(self, creds=None):
            seen["creds"] = creds

        def open(self):
            return self

        def close(self):
            pass

    class Tx:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def one(self, *a, **k):
            return {"local_id_floor": 10_000_000, "direction": None}

    class Eng:
        def __init__(self, cfg, source, files, quiet=False):
            seen["files"] = files
            self.pool = self
            self.floor = None

        def tx(self, readonly=False):
            return Tx()

        def reconcile_run(self):
            return {"result": {"reconciliation": {"ok": True}}, "result_sha256": "x"}

        def close(self):
            pass

    monkeypatch.setattr(run_mod.S, "Source", Src)
    monkeypatch.setattr(run_mod.E, "Engine", Eng)
    assert run_mod.main(["reconcile"]) == 0
    assert seen["creds"]["user"] == "u"
    assert seen["files"].source_dir == str(updir)
    assert "the upload folder %s; then the eLabFTW API" % updir in capsys.readouterr().out


def test_a_run_with_no_file_source_says_so_and_does_not_blame_the_mount(tmp_path, monkeypatch):
    envfile, _ = _settings_file(tmp_path, monkeypatch)
    envfile.write_text("OAP_FILES_ROOT=%s\n" % (tmp_path / "files"))
    f = Files.from_settings(None, settings_mod.load(str(envfile)))
    data, why = f.fetch(None, 1, {"long_name": "ab/x.txt"}, {})
    assert data is None
    assert "OAP_SOURCE_UPLOADS_DIR is not set" in why and "Dev/Ops" not in why
    # named but not there: the setting is named too
    envfile.write_text("OAP_SOURCE_UPLOADS_DIR=%s\n" % (tmp_path / "gone"))
    f = Files.from_settings(None, settings_mod.load(str(envfile)))
    assert "is not a folder here" in f.fetch(None, 1, {"long_name": "ab/x.txt"}, {})[1]


def test_first_run_reconciles_with_no_difference(mig):
    rec = mig["first"]["result"]["reconciliation"]
    # the one difference is the upload whose bytes do not exist: listed, with its reason, not hidden
    assert rec["differences"] == [{"table": "uploads", "source_id": "52", "difference": "missing in LabLynx OAP",
                                   "reason": NO_BYTES}]
    assert not rec["ok"]
    assert all(v.get("content_differences", 0) == 0 and v.get("extra_in_oap", 0) == 0 for v in rec["tables"].values())
    assert rec["tables"]["experiments"]["carried"] == 2
    assert rec["tables"]["experiments_comments"]["skip_reasons"] == {"its record does not exist in 2.x": 1}
    assert rec["tables"]["authfail"]["state"] == "not carried"
    assert mig["first"]["total_writes"] > 0


def test_ids_people_and_times_are_kept(mig):
    p = mig["pool"]
    r = _one(p, "SELECT title, owner_id, created_at, modified_by, category_id, metadata, elabid FROM oap.records "
                "WHERE kind_id = 1 AND id = 7")
    assert r["title"] == "First" and r["owner_id"] == 2 and r["modified_by"] == 2 and r["category_id"] == 4
    assert r["created_at"] == dt.datetime(2026, 1, 5, 10, 0, tzinfo=UTC)          # TIMESTAMP: already UTC
    assert r["elabid"] == "20260105-" + "a" * 40
    gone = _one(p, "SELECT state, category_id, locked, locked_at FROM oap.records WHERE kind_id = 1 AND id = 9")
    assert gone["state"] == 3 and gone["category_id"] is None and gone["locked"] and gone["locked_at"] is not None
    ev = {r["id"]: r for r in [_one(p, "SELECT id, start_at, end_at FROM oap.events WHERE id = :i", i=i) for i in (41, 42)]}
    assert ev[41]["start_at"] == dt.datetime(2026, 3, 8, 7, 30, tzinfo=UTC)        # CST, -6 h
    assert ev[41]["end_at"] == dt.datetime(2026, 3, 8, 8, 30, tzinfo=UTC)          # 03:30 CDT, -5 h
    assert ev[42]["start_at"] == dt.datetime(2026, 7, 1, 15, 0, tzinfo=UTC)        # CDT, -5 h
    u = _one(p, "SELECT id, email, last_login_at, prefs FROM oap.users WHERE id = 1")
    assert u["last_login_at"] == dt.datetime(2026, 3, 8, 7, 30, tzinfo=UTC)
    assert "password_hash" not in canon.json_value(u["prefs"]) and canon.json_value(u["prefs"])["lang"] == "en_GB"
    acc = _one(p, "SELECT count(*) AS n FROM oap.record_access ra JOIN oap.records r ON r.rid = ra.rid "
                  "WHERE r.kind_id = 1 AND r.id = 7 AND ra.access_right = 'r' AND ra.principal = 'u' "
                  "AND ra.principal_id = 3")
    assert acc["n"] == 1


def test_template_gets_a_stable_generated_elabid(mig):
    r = _one(mig["pool"], "SELECT elabid, canread_target FROM oap.records WHERE kind_id = 3 AND id = 2")
    assert re.fullmatch(r"20251201-[0-9a-f]{40}", r["elabid"])
    assert r["elabid"] == M.template_elabid(3, 2, dt.datetime(2025, 12, 1, tzinfo=UTC))
    assert canon.json_value(r["canread_target"]) == {"base": 10, "teams": [5], "users": [], "teamgroups": []}


def test_history_is_imported_with_origin_author_and_previous_value(mig):
    rows = []
    with mig["pool"].tx() as tx:
        rows = tx.all("SELECT target, old_value, new_value, actor_user_id, origin, orig_at FROM oap.audit_events "
                      "WHERE origin = 'elabftw-import' AND category = 'record.update' ORDER BY id")
    assert [(r["old_value"], r["new_value"]) for r in rows] == [(None, "Draft"), ("Draft", "First")]
    assert rows[0]["actor_user_id"] == 2 and rows[0]["orig_at"] == dt.datetime(2026, 1, 5, 10, 0, tzinfo=UTC)


def test_files_are_carried_with_their_hash_or_reported(mig):
    up = _one(mig["pool"], "SELECT sha256, size, storage_name FROM oap.uploads WHERE id = 51")
    assert bytes(up["sha256"]).hex() == hashlib.sha256(FILE_BYTES).hexdigest() and up["storage_name"] == "ab/abcd-1.txt"
    assert _one(mig["pool"], "SELECT count(*) AS n FROM oap.uploads WHERE id = 52")["n"] == 0
    up = mig["first"]["result"]["reconciliation"]["tables"]["uploads"]
    assert up["missing_reasons"] == {NO_BYTES: 1} and up["carried"] == 2 and up["oap_rows"] == 1


def test_second_run_writes_nothing_and_reports_the_same_result(mig):
    second = mig["eng"].migrate_full(trigger="cli")
    assert second["total_writes"] == 0
    assert second["result_sha256"] == mig["first"]["result_sha256"]


def test_3x_only_ids_start_at_the_floor(mig):
    with mig["pool"].tx() as tx:
        tid = tx.val("INSERT INTO oap.tags (team_id, tag) VALUES (5, 'made in 3.x') RETURNING id")
        assert tid >= 10_000_000
        tx.run("DELETE FROM oap.tags WHERE id = :i", i=tid)


def test_sync_cycle_carries_changes_reports_replaced_3x_edits_and_keeps_3x_rows(mig):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    rid = _one(p, "SELECT rid FROM oap.records WHERE kind_id = 1 AND id = 7")["rid"]
    with p.tx() as tx:              # an edit made in 3.x, and a comment that exists only in 3.x
        tx.run("UPDATE oap.records SET title = 'Edited in 3.x' WHERE rid = :r", r=rid)
        only3x = tx.val("INSERT INTO oap.comments (rid, user_id, body) VALUES (:r, 3, '3.x only') RETURNING id", r=rid)
    assert eng.cycle()["tables"] == {}                       # nothing moved on 2.x yet
    now = dt.datetime.now(UTC).replace(microsecond=0, tzinfo=None)
    src.write("UPDATE experiments SET body = '<p>Body two</p>', modified_at = ? WHERE id = 7", now.isoformat(" "))
    src.write("INSERT INTO experiments_comments VALUES (13, ?, ?, 7, 'New from 2.x', 2, 0)",
              now.isoformat(" "), now.isoformat(" "))
    src.write("DELETE FROM tags2entity WHERE id = 2")
    src.write("INSERT INTO experiments_changelog VALUES (33, 7, 2, ?, ?, 'body', '<p>Body two</p>')",
              now.isoformat(" "), now.isoformat(" "))
    out = eng.cycle()
    assert set(out["tables"]) >= {"experiments", "experiments_comments", "tags2entity", "experiments_changelog"}
    r = _one(p, "SELECT title, body, search_text FROM oap.records WHERE rid = :r", r=rid)
    assert r["title"] == "First" and r["body"] == "<p>Body two</p>"          # 2.x wins: in phase A, 2.x is the source of truth
    assert "urgent" not in r["search_text"] and "buffer" in r["search_text"]
    replaced = out["replaced_3x_edits"]
    assert len(replaced) == 1 and replaced[0]["source_id"] == "7"
    assert {f["field"] for f in replaced[0]["fields"]} >= {"title"}
    assert _one(p, "SELECT body FROM oap.comments WHERE id = :i", i=only3x)["body"] == "3.x only"
    assert _one(p, "SELECT count(*) AS n FROM oap.comments WHERE body = 'New from 2.x'")["n"] == 1
    assert _one(p, "SELECT count(*) AS n FROM oap.record_tags WHERE rid = :r", r=rid)["n"] == 1
    with p.tx() as tx:
        lags = tx.all("SELECT source_table, lag_seconds FROM oap.sync_lag ORDER BY id")
    assert {x["source_table"] for x in lags} >= {"experiments", "experiments_comments"}
    assert all(0 <= float(x["lag_seconds"]) < 120 for x in lags)
    rec = eng.reconcile_now()
    assert [d["source_id"] for d in rec["differences"]] == ["52"]          # still only the file with no bytes
    assert rec["records_only_in_3x"] == 0


def test_a_deleted_upload_is_carried_without_fetching_its_bytes_again(mig, tmp_path):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    saved = eng.files
    eng.files = Files(saved.store, source_dir=str(tmp_path))          # the bytes are gone from the source
    try:
        src.write("UPDATE uploads SET state = 3 WHERE id = 51")
        out = eng.cycle()
    finally:
        eng.files = saved
    assert out["tables"]["uploads"]["written"] == 1
    up = _one(p, "SELECT state, sha256 FROM oap.uploads WHERE id = 51")
    assert up["state"] == 3 and bytes(up["sha256"]).hex() == hashlib.sha256(FILE_BYTES).hexdigest()


def test_lag_and_last_cycle_are_exported_as_metrics(mig):
    from oap.sync import status
    with mig["pool"].tx(readonly=True) as tx:
        text = status.metrics_text(tx)
    assert 'oap_sync_lag_seconds{quantile="0.95"}' in text and "oap_sync_last_cycle_age_seconds" in text


def test_stop_after_is_three_polls_and_at_least_a_minute():
    assert E.stop_after(15) == 60 and E.stop_after(30) == 90 and E.stop_after(5) == 60


def test_a_stop_is_recorded_and_its_catch_up_is_left_out_of_the_delay(mig):
    from oap.sync import status
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    with p.tx() as tx:              # the sync last looked ten minutes ago, and this process is new
        tx.run("UPDATE oap.sync_fingerprints SET taken_at = now() - interval '10 minutes' "
               "WHERE source_table = '(cycle)' AND scope_key = '*'")
        before = status._lag(tx)
    eng.last_active = None
    # 2.x stamps a change with the time it was made; the stop is the ten minutes set above
    during = (dt.datetime.now(UTC) + dt.timedelta(seconds=1)).replace(microsecond=0, tzinfo=None)
    src.write("UPDATE experiments SET body = '<p>Made during the stop</p>', modified_at = ? WHERE id = 7",
              during.isoformat(" "))
    out = eng.cycle()
    stop = out["stop"]
    assert stop and stop["changes"] >= 1 and stop["stopped_s"] >= 590 and stop["catch_up_s"] >= 0
    with p.tx() as tx:
        rows = tx.all("SELECT catch_up, lag_seconds FROM oap.sync_lag WHERE run_id = :r", r=out["run"])
        after = status._lag(tx)
        stops = status._stops(tx)
        text = status.metrics_text(tx)
    assert rows and all(r["catch_up"] for r in rows)
    assert after == before                       # the catch-up changes do not move the delay figures
    assert stops["n"] == 1 and stops["last"]["changes"] == stop["changes"]
    assert "oap_sync_stops_24h 1" in text and "oap_sync_last_catch_up_seconds" in text
    # the next cycle in the same process is no stop, and its changes count again
    now = (dt.datetime.now(UTC) + dt.timedelta(seconds=2)).replace(microsecond=0, tzinfo=None)
    src.write("UPDATE experiments SET body = '<p>Made while running</p>', modified_at = ? WHERE id = 7",
              now.isoformat(" "))
    out2 = eng.cycle()
    assert out2["stop"] is None
    with p.tx() as tx:
        rows2 = tx.all("SELECT catch_up, lag_seconds FROM oap.sync_lag WHERE run_id = :r", r=out2["run"])
        after2 = status._lag(tx)
    assert rows2 and not any(r["catch_up"] for r in rows2) and after2["n"] == after["n"] + len(rows2)
    assert after2["max"] < 120


def test_a_run_asked_for_through_the_api_is_run_by_the_sync_process(mig):
    from oap.worker import jobs
    eng, p = mig["eng"], mig["pool"]
    with p.tx() as tx:
        tx.run("UPDATE oap.sync_settings SET direction = 'A', enabled = true WHERE id = 1")
        j1 = jobs.enqueue(tx, "sync", {"requested_by": 1})
    assert eng.run_requested() == (j1, "done")
    with p.tx() as tx:
        j = tx.one("SELECT state, payload FROM oap.jobs WHERE id = :i", i=j1)
        run = tx.one("SELECT trigger FROM oap.sync_runs ORDER BY id DESC LIMIT 1")
        j2 = jobs.enqueue(tx, "reconcile", {})
    assert j["state"] == "done" and "result" in j["payload"]
    assert eng.run_requested() == (j2, "done")
    with p.tx() as tx:
        j = tx.one("SELECT state, payload FROM oap.jobs WHERE id = :i", i=j2)
        assert j["state"] == "done" and j["payload"]["result"]["reconciled"] in (True, False)
        assert tx.one("SELECT trigger FROM oap.sync_runs ORDER BY id DESC LIMIT 1")["trigger"] == "manual"
        tx.run("UPDATE oap.sync_settings SET enabled = false WHERE id = 1")
        j3 = jobs.enqueue(tx, "sync", {})
    assert eng.run_requested() == (j3, "failed")                     # the sync is switched off: refused, not retried
    with p.tx() as tx:
        assert "switched off" in tx.one("SELECT last_error FROM oap.jobs WHERE id = :i", i=j3)["last_error"]
        tx.run("UPDATE oap.sync_settings SET direction = 'off', enabled = false WHERE id = 1")
    assert eng.run_requested() is None


def test_a_team_deleted_on_2x_leaves_only_when_empty(mig):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    src.write("INSERT INTO teams VALUES (91, 'Sandbox one', '2026-10-29 17:00:00', 1)")
    src.write("INSERT INTO teams VALUES (92, 'Sandbox two', '2026-10-29 17:00:00', 1)")
    eng.cycle()
    with p.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.teams WHERE id IN (91, 92)") == 2
        # something in LabLynx OAP belongs to team 92: a member added on 3.x
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (3, 92)")
    src.write("DELETE FROM teams WHERE id IN (91, 92)")
    eng.cycle()
    with p.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.teams WHERE id = 91") == 0          # empty: removed with 2.x
        assert tx.val("SELECT count(*) FROM oap.teams WHERE id = 92") == 1          # holds a member: kept
        tx.run("DELETE FROM oap.memberships WHERE team_id = 92")
    # empty now, and still gone from 2.x: it leaves the next time 2.x's team list changes (removals are
    # looked for when a table's fingerprint moves)
    src.write("INSERT INTO teams VALUES (93, 'Sandbox three', '2026-10-29 17:00:00', 1)")
    eng.cycle()
    with p.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.teams WHERE id = 92") == 0
    src.write("DELETE FROM teams WHERE id = 93")
    eng.cycle()


def test_an_account_deleted_on_2x_leaves_only_when_it_owns_nothing(mig):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    cols = [c for c, _t in TABLES["users"]]
    def add(uid, email):
        row = {c: None for c in cols}
        row.update(userid=uid, email=email, firstname="ZZ", lastname="Sandbox", validated=1,
                   created_at="2026-10-29 17:00:00")
        src.write("INSERT INTO users (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" * len(cols))), *[row[c] for c in cols])
    add(191, "zz-sandbox-191@example.invalid")
    add(192, "zz-sandbox-192@example.invalid")
    eng.cycle()
    with p.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE id IN (191, 192)") == 2
        tx.run("INSERT INTO oap.memberships (user_id, team_id) VALUES (192, 1)")      # 192 belongs somewhere on 3.x
    src.write("DELETE FROM users WHERE userid IN (191, 192)")
    eng.cycle()
    with p.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE id = 191") == 0            # owns nothing: removed
        assert tx.val("SELECT count(*) FROM oap.users WHERE id = 192") == 1            # a membership: kept
        tx.run("DELETE FROM oap.memberships WHERE user_id = 192")
    add(193, "zz-sandbox-193@example.invalid")          # the next change to 2.x's user list
    eng.cycle()
    with p.tx() as tx:
        assert tx.val("SELECT count(*) FROM oap.users WHERE id = 192") == 0
    src.write("DELETE FROM users WHERE userid = 193")
    eng.cycle()


def test_a_second_process_is_refused_while_one_runs(mig):
    other = E.Engine(mig["cfg"], mig["src"], None, quiet=True)
    try:
        with pytest.raises(E.Busy):
            other.start_run("sync", "cli")
        assert other.run_forever(max_seconds=1, force=True) == 2
    finally:
        other.close()


def test_a_batch_with_a_bad_row_reports_it_and_carries_the_rest(mig):
    eng, src = mig["eng"], mig["src"]
    src.write("INSERT INTO teams VALUES (6, 'home', '2025-01-01 00:00:00', 1)")     # same name as team 1, other case
    src.write("INSERT INTO teams VALUES (7, 'Lab Seven', '2025-01-01 00:00:00', 1)")
    out = eng.cycle()
    assert _one(mig["pool"], "SELECT count(*) AS n FROM oap.teams WHERE id = 7")["n"] == 1
    assert _one(mig["pool"], "SELECT count(*) AS n FROM oap.teams WHERE id = 6")["n"] == 0
    assert out["tables"]["teams"]["written"] == 1


# A person's stored limit is not carried: everyone on 2.x holds the same one, and carrying it would cap every list. What
# was assumed: a limit carried before is one equal to 2.x's own, and the reconciliation's list is named explained.
def _prefs(p, uid):
    return canon.json_value(_one(p, "SELECT prefs FROM oap.users WHERE id = :u", u=uid)["prefs"])


def _plant_limit(p, uid, value):
    with p.tx() as tx:
        tx.run("UPDATE oap.users SET prefs = prefs || CAST(:v AS jsonb) WHERE id = :u", v=json.dumps({"limit_nb": value}), u=uid)


def _limit_on_2x(src, uid):
    src.write("UPDATE users SET limit_nb = 15 WHERE userid = ?", uid)
    return 15


def test_a_stored_limit_is_not_carried(mig):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    _limit_on_2x(src, 1)
    src.write("UPDATE users SET firstname = 'Ada Lovelace', lang = 'en_US' WHERE userid = 1")
    eng.cycle()
    assert "limit_nb" not in _prefs(p, 1)


def test_a_limit_carried_before_goes_at_the_next_replication_and_stays_gone(mig):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    _plant_limit(p, 1, _limit_on_2x(src, 1))
    eng.cycle()
    assert "limit_nb" not in _prefs(p, 1)
    assert eng.cycle()["tables"] == {}


def test_a_limit_the_person_set_in_3x_stays(mig):
    eng, src, p = mig["eng"], mig["src"], mig["pool"]
    _limit_on_2x(src, 1)
    _plant_limit(p, 1, 40)
    eng.cycle()
    assert _prefs(p, 1)["limit_nb"] == 40
    with p.tx() as tx:
        tx.run("UPDATE oap.users SET prefs = prefs - 'limit_nb' WHERE id = 1")


def test_the_reconciliation_lists_the_limit_as_an_explained_difference(mig):
    eng, src = mig["eng"], mig["src"]
    _limit_on_2x(src, 1)
    rec = eng.reconcile_now()
    assert "limit_nb" in json.dumps(rec["explained"])
    assert "limit_nb" not in json.dumps(rec["differences"])


def test_sql_names_come_from_closed_lists():
    assert M.OAP_TABLES <= set(A.KEYEXPR)
    assert D.SOURCE_NAME.fullmatch("modified_at") and not D.SOURCE_NAME.fullmatch("x`; DROP")
    with pytest.raises(ValueError):
        db.ident("x; drop", M.OAP_COLUMNS)
