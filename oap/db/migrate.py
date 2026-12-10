# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The migration runner: the only way the schema changes.

Numbered SQL files in oap/migrations (0001_schema_v1.sql, 0002_..., ...) are applied in order,
each once, each inside one transaction, and recorded in oap.schema_migrations with the file's
SHA-256. Forward only: a mistake is fixed by the next migration. The runner stops, changing
nothing, when a file that was already applied has changed, when an applied version has no file,
or when a file is numbered below one already applied (a gap filled in later).

REWORDED COMMENTS (REWORDED below). A file whose comment lines were reworded after it was applied, and
nothing else, is listed by name with the fingerprint it had and the one it has now. An installation that
recorded the old fingerprint accepts that file only while it has exactly the new one; any other change,
and the old fingerprint on any other file, is still refused. Each entry is reviewed: the SQL outside its
comment lines is byte-identical before and after.

RESTATED (when the Platform stopped naming another product). 0001 is the one file whose SQL was also changed after
it was applied: it named another product in four places (a column comment, a check, a default, a comment line), and it now creates the Platform's own names
instead. It is listed in REWORDED like the others, because migration 0023 restates exactly those four things on every
database, so a database that ran the old 0001 and one that runs the new one leave 0023 with the same schema
(tests/unit/test_migration_rewording.py proves it against the old file, read from git).

WHERE THE BOOKKEEPING IS. The platform's schema was named occ until migration 0007 renamed it oap
(the terminology pass, Charter 7.6), and the bookkeeping table moved with it. So the runner looks for it under oap
first and occ second, every time it reads or writes it: a database not yet at 0007 keeps its
history in occ.schema_migrations, and 0007 itself, which runs while the table is still in occ and
ends with it in oap, is recorded wherever the table is once the file has run. A database holding
the table in both schemas is refused: that is not a state any migration leaves.
"""
import hashlib
import os
import re
import time

from . import connect, ident

MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "migrations")
NAME = re.compile(r"^(\d{4})_([a-z0-9_]+)\.sql$")


class MigrationError(Exception):
    pass


# (version, name): {fingerprint it had: fingerprint it has now}. Comment-only rewording
# (no other product's name and no internal reference in the public repository); SQL outside the comment lines
# unchanged, checked with git on 2026-11-20 and 2026-11-25. A file reworded twice lists both earlier fingerprints.
REWORDED = {
    (1, "schema_v1"): {      # RESTATED above: 0023 brings a database that ran the old file to the same schema
        "0e71539c19f715c831f97fd85758cacc3531de9f767b9d086a6333f877c8ff21":
            "f0e2d19b8c0bc206bac746e0fd7a2bc4952c4b958bd0b6269e9946710ad9e84f"},
    (4, "api_keys_migrated_hash"): {
        "9aec704660ab41a8b38a47aaba6a2255445833301df086a5e84c359b22bfe44d":
            "6e1738b61e52ea3018d551c9770d3724c5c4dc5233ea46fa41adf33c7e4fd39d"},
    (20, "new_team_defaults_match_2x"): {
        "cc93336c9ace3eb5e97209ece1ad8d464a7d05964470060c72376aae57cceddf":
            "0b3cf69d789db23747b87c703a8fba066326170c3accfdda5f35f7b1e4414639",
        "967984eae81a9cd446ad9e83a4ea730e18c4b9b38d810975a2765871b4620a72":
            "0b3cf69d789db23747b87c703a8fba066326170c3accfdda5f35f7b1e4414639"},
    (21, "reindex_char_btree"): {
        "a2d76e4dd47cb31387fd96bb148b6ae803abf46a57c63011fa007fd25003eedd":
            "e1ccbd92c8742ad92afea3249546c9cf3a2ad9e683d85fd93c266f78d00aba64"},
    (22, "load_indexes"): {
        "b1e2a93b2f9be79f208408237723b3a887d3e4bb9d9a0299fe3d40671965165f":
            "c4f8c18c27c592ffbe36488e4179fa992648761ff391112f1f436ed1c1717d42"},
}


def current_fingerprint(version, name, recorded):
    """The fingerprint a recorded one stands for now: the reworded file's, when REWORDED lists it, else itself."""
    return REWORDED.get((version, name), {}).get(recorded, recorded)


def files(directory=MIGRATIONS_DIR):
    out = []
    for n in sorted(os.listdir(directory)):
        m = NAME.match(n)
        if not m:
            continue
        path = os.path.join(directory, n)
        with open(path, "rb") as fh:
            data = fh.read()
        out.append({"version": int(m.group(1)), "name": m.group(2), "path": path,
                    "sha256": hashlib.sha256(data).hexdigest(), "sql": data.decode("utf-8")})
    versions = [f["version"] for f in out]
    if len(set(versions)) != len(versions):
        raise MigrationError("two migration files share a number")
    return out


# The schema that holds the bookkeeping, newest name first (0007 renamed occ to oap).
LEDGER_SCHEMAS = ("oap", "occ")


def ledger_schema(con):
    """The schema holding schema_migrations now: 'oap', 'occ', or None on an empty database."""
    found = [s for s in LEDGER_SCHEMAS
             if con.run("SELECT to_regclass(:t) IS NOT NULL", t=s + ".schema_migrations")[0][0]]
    if len(found) > 1:
        raise MigrationError("schema_migrations exists in both %s; the database is in no state a migration "
                             "leaves, so nothing is applied" % " and ".join(found))
    return found[0] if found else None


def applied(con):
    schema = ledger_schema(con)
    if schema is None:
        return []
    rows = con.run("SELECT version, name, sha256 FROM %s.schema_migrations ORDER BY version" % ident(schema, LEDGER_SCHEMAS))
    return [{"version": r[0], "name": r[1], "sha256": r[2]} for r in rows]


def plan(con, directory=MIGRATIONS_DIR):
    """What would be applied, after checking that history and files agree."""
    fs = files(directory)
    by_version = {f["version"]: f for f in fs}
    done = applied(con)
    for a in done:
        f = by_version.get(a["version"])
        if f is None:
            raise MigrationError("migration %04d is recorded as applied but its file is missing" % a["version"])
        if f["sha256"] != current_fingerprint(a["version"], a["name"], a["sha256"]):
            raise MigrationError("migration %04d_%s changed after it was applied (recorded %s, file %s)"
                                 % (a["version"], a["name"], a["sha256"][:12], f["sha256"][:12]))
    top = max((a["version"] for a in done), default=0)
    pending = [f for f in fs if f["version"] not in {a["version"] for a in done}]
    late = [f for f in pending if f["version"] < top]
    if late:
        raise MigrationError("migration %04d is numbered below one already applied (%04d)" % (late[0]["version"], top))
    return done, pending


def first_provider_needs_a_choice(con):
    """#103 R94: True when this database already holds two or more enabled identity providers and none of them is validly
    named for first sign-ins (a restore, or an update of an installation set up before the choice was kept). Read-only;
    False when the tables are not there yet (a new database) or the choice is valid."""
    try:
        if not con.run("SELECT to_regclass('oap.idps') IS NOT NULL AND to_regclass('oap.site_config') IS NOT NULL")[0][0]:
            return False
        ids = [r[0] for r in con.run("SELECT id FROM oap.idps WHERE enabled")]
        named = con.run("SELECT value FROM oap.site_config WHERE name = 'signin_first_provider'")
    except Exception:       # noqa: BLE001 - an older layout: nothing to judge here
        return False
    value = (named[0][0] if named and named[0][0] else "").strip()
    return len(ids) >= 2 and not (value.isdigit() and int(value) in ids)


NO_ADMIN_WORDS = ("This installation is in use and has no active site administrator, so nothing was changed. Make one "
                  "person an active site administrator first, by the lockout procedure in the Administrator's Guide "
                  "(#103 R92 (2)).")


def first_admin_will_be_made(con, email):
    """#103 R93 / #137 R71 (4): True when the start's first-admin step will make a site administrator: the address is
    valid and the flag in site_config says none was ever made here. Read-only."""
    email = (email or "").strip().lower()
    if "@" not in email:
        return False
    try:
        return not con.run("SELECT 1 FROM oap.site_config WHERE name = 'oap_first_admin_made'")
    except Exception:       # noqa: BLE001
        return False


def no_active_administrator(con):
    """#103 R92 (2): True when this database is in use (it has a person besides the Host's own account) and has no active
    site administrator: approved, not archived or deleted, not past an end date, with a membership that isn't archived.
    Read-only. False when the tables are not there yet (a new database). The end date is read leniently (a day's
    grace in the installation's zone), so an update never stops by mistake."""
    try:
        if not con.run("SELECT to_regclass('oap.users') IS NOT NULL AND to_regclass('oap.memberships') IS NOT NULL")[0][0]:
            return False
        cols = {r[0] for r in con.run("SELECT column_name FROM information_schema.columns WHERE table_schema = 'oap' "
                                      "AND table_name = 'users'")}
        if not {"validated", "valid_until", "archived_at", "deleted_at", "is_sysadmin"} <= cols:
            return False                   # an older layout: nothing to judge here
        used = con.run("SELECT 1 FROM oap.users WHERE lower(email) <> 'host@oap-service.invalid' AND deleted_at IS NULL LIMIT 1")
        if not used:
            return False
        active = con.run("SELECT 1 FROM oap.users u WHERE u.is_sysadmin AND u.archived_at IS NULL AND u.deleted_at IS NULL "
                         "AND u.validated AND (u.valid_until IS NULL OR u.valid_until >= current_date - 1) "
                         "AND EXISTS (SELECT 1 FROM oap.memberships m WHERE m.user_id = u.id AND NOT m.is_archived) LIMIT 1")
        return not active
    except Exception:       # noqa: BLE001 - an older layout: nothing to judge here
        return False


def _mark_new(con):
    """A database that this run made from nothing is marked as new with this version (#103 R93 (7): 1.0.0 is installed new
    only, so a later update check can tell it from one made by 0.2.0 or 0.3.x). Data only."""
    from .. import __version__
    schema = ledger_schema(con)
    if schema is None or not con.run("SELECT to_regclass('%s.site_config') IS NOT NULL" % ident(schema, LEDGER_SCHEMAS))[0][0]:
        return
    con.run("INSERT INTO %s.site_config (name, value) VALUES ('installed_new_with', :v) ON CONFLICT DO NOTHING"
            % ident(schema, LEDGER_SCHEMAS), v=__version__)


def migrate(params, directory=MIGRATIONS_DIR, log=print, first_admin_email=""):
    """Apply every pending migration. Returns the list of versions applied."""
    con = connect(params)
    try:
        _done, pending = plan(con, directory)
        if pending and first_provider_needs_a_choice(con):
            raise MigrationError("Two or more identity providers are enabled and none is named for first sign-ins, so "
                                 "nothing was changed. A site administrator names one first: `oap sign-in-binding "
                                 "first-provider --idp N` (#103 R94).")
        if pending and no_active_administrator(con) and not first_admin_will_be_made(con, first_admin_email):
            raise MigrationError(NO_ADMIN_WORDS)
        out = []
        for f in pending:
            t0 = time.monotonic()
            con.run("BEGIN")
            try:
                con.execute_simple(f["sql"])
                # Found again after the file ran: 0007 starts with the table in occ and leaves it in oap.
                schema = ledger_schema(con)
                if schema is None:
                    raise MigrationError("migration %04d_%s left no schema_migrations table" % (f["version"], f["name"]))
                con.run("SET search_path = %s, public" % ident(schema, LEDGER_SCHEMAS))
                ms = int((time.monotonic() - t0) * 1000)
                con.run("INSERT INTO %s.schema_migrations (version, name, sha256, duration_ms) "
                        "VALUES (:v, :n, :s, :ms)" % ident(schema, LEDGER_SCHEMAS), v=f["version"], n=f["name"], s=f["sha256"], ms=ms)
                con.run("COMMIT")
            except Exception:
                con.run("ROLLBACK")
                raise
            log("applied %04d_%s (%d ms)" % (f["version"], f["name"], ms))
            out.append(f["version"])
        if out and not _done:
            _mark_new(con)
        return out
    finally:
        con.close()


def status(params, directory=MIGRATIONS_DIR):
    con = connect(params)
    try:
        fs = files(directory)
        head = max((f["version"] for f in fs), default=0)
        done = []
        try:
            done = applied(con)                 # refused when the bookkeeping is in both schemas
            _d, pending = plan(con, directory)
            problem = None
        except MigrationError as e:
            pending, problem = [], str(e)
        current = max((a["version"] for a in done), default=0)
        return {"head": head, "current": current, "at_head": current == head and not problem,
                "pending": [f["version"] for f in pending], "problem": problem}
    finally:
        con.close()
