# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Scratch databases for the tests, and the fresh-build comparison (does a database built from
every migration match the target?).

A scratch database is named oap_scratch_<suffix>, made by a check and dropped by the same check.
The comparison builds a scratch database from migration 0001 to the newest and compares
`pg_dump --schema-only` of the oap schema, and the installed extensions, with a target database.
"""
import os
import re
import secrets
import subprocess
import time
from contextlib import contextmanager

from . import connect, ident, migrate, pg_tool

NAME_RE = re.compile(r"^oap_scratch_[a-z0-9_]{1,40}$")


# The sessions a drop ends: this role's own on the database, never another role's and never this one.
END_OWN_SESSIONS = ("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :name "
                    "AND pid <> pg_backend_pid() AND usename = current_user")


def _admin(params):
    return connect(dict(params))


def create(params, suffix=None):
    name = "oap_scratch_%s" % (suffix or secrets.token_hex(4))
    if not NAME_RE.match(name):
        raise ValueError("a scratch database is named oap_scratch_<letters, digits, underscores>")
    # Making a database copies template1 and is refused while another session is copying or using
    # it; with a database per test file and other checks making theirs at the same time, that
    # happens, so a refusal is retried a few times before it counts.
    for attempt in range(6):
        con = _admin(params)
        try:
            con.run('CREATE DATABASE "%s"' % ident(name, NAME_RE))     # identifiers cannot be parameters
            return name
        except Exception as ex:                                             # noqa: BLE001
            if attempt == 5 or "being accessed by other users" not in str(ex):
                raise
        finally:
            con.close()
        time.sleep(0.5 * (attempt + 1))
    return name


def drop(params, name):
    """Drop a scratch database, ending this role's own sessions on it first.

    WITH (FORCE) needs the right to end EVERY session on the database, and a role that is not a superuser has no right
    to end a background worker the server started there (autovacuum on a freshly loaded copy): "permission denied to
    terminate process". On the lablynxone stack the Platform's role is not a superuser, and a large copy keeps
    autovacuum busy longer than any retry. So there is no FORCE: the role ends its own
    sessions, which it may always do, and the plain drop has the server itself stop autovacuum on the database. A
    session of another role still on it is never ended: the drop is retried while it closes, then refused with the
    server's reason."""
    if not NAME_RE.match(name):
        raise ValueError("refusing to drop a database that is not a scratch database: %s" % name)
    quoted = ident(name, NAME_RE)
    for attempt in range(8):
        con = _admin(params)
        try:
            con.run(END_OWN_SESSIONS, name=name)
            con.run('DROP DATABASE IF EXISTS "%s"' % quoted)
            return
        except Exception as ex:                                             # noqa: BLE001
            if attempt == 7 or "being accessed by other users" not in str(ex):
                raise
        finally:
            con.close()
        time.sleep(0.5 * (attempt + 1))


def leftovers(params):
    con = _admin(params)
    try:
        return [r[0] for r in con.run("SELECT datname FROM pg_database WHERE datname LIKE 'oap\\_scratch\\_%' "
                                      "ORDER BY datname")]
    finally:
        con.close()


def params_for(params, dbname):
    p = dict(params)
    p["database"] = dbname
    return p


@contextmanager
def scratch(params, suffix=None, migrated=True):
    """A scratch database, migrated to the newest file, dropped afterwards whatever happens."""
    name = create(params, suffix)
    try:
        if migrated:
            migrate.migrate(params_for(params, name), log=lambda *_: None)
        yield name
    finally:
        drop(params, name)


_SKIP = re.compile(r"^(--|\\restrict|\\unrestrict|SET |SELECT pg_catalog\.set_config)")


def schema_dump(params, dbname):
    """The oap schema's DDL as pg_dump writes it, without comments and session settings."""
    reach, env = pg_tool(params)
    out = subprocess.run(["pg_dump", "--schema-only", "--no-owner", "--no-privileges", "--schema=oap"] + reach
                         + ["--dbname=" + dbname], env=env, check=True, capture_output=True, text=True, timeout=300).stdout
    lines = [ln for ln in out.splitlines() if ln.strip() and not _SKIP.match(ln)]
    return "\n".join(lines) + "\n"


def extensions(params, dbname):
    con = connect(params_for(params, dbname))
    try:
        return sorted((r[0], r[1]) for r in con.run("SELECT extname, extversion FROM pg_extension"))
    finally:
        con.close()


def compare_fresh(params, target_db, suffix=None):
    """Build a fresh scratch database from the migrations; compare it with target_db.
    Returns (same: bool, report: dict)."""
    import difflib
    with scratch(params, suffix=suffix) as fresh:
        a = schema_dump(params, fresh)
        b = schema_dump(params, target_db)
        ea, eb = extensions(params, fresh), extensions(params, target_db)
        ma = _migrations(params, fresh)
        mb = _migrations(params, target_db)
    diff = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "fresh", target_db, lineterm="", n=1))
    report = {"fresh_lines": len(a.splitlines()), "target_lines": len(b.splitlines()), "diff": diff[:200],
              "extensions_fresh": ea, "extensions_target": eb, "migrations_fresh": ma, "migrations_target": mb,
              "tables_fresh": a.count("CREATE TABLE "), "tables_target": b.count("CREATE TABLE ")}
    same = not diff and ea == eb and ma == mb
    return same, report


def _migrations(params, dbname):
    con = connect(params_for(params, dbname))
    try:
        # a fingerprint recorded before a comment-only rewording compares as the file's present one
        return [(r[0], r[1], migrate.current_fingerprint(r[0], r[1], r[2]))
                for r in con.run("SELECT version, name, sha256 FROM oap.schema_migrations "
                                                    "ORDER BY version")]
    finally:
        con.close()
