# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""The migration runner: the only way the schema changes.

Numbered SQL files in oap/migrations (0001_schema_v1.sql, 0002_..., ...) are applied in order,
each once, each inside one transaction, and recorded in oap.schema_migrations with the file's
SHA-256. Forward only: a mistake is fixed by the next migration. The runner stops, changing
nothing, when a file that was already applied has changed, when an applied version has no file,
or when a file is numbered below one already applied (a gap filled in later).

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
        if f["sha256"] != a["sha256"]:
            raise MigrationError("migration %04d_%s changed after it was applied (recorded %s, file %s)"
                                 % (a["version"], a["name"], a["sha256"][:12], f["sha256"][:12]))
    top = max((a["version"] for a in done), default=0)
    pending = [f for f in fs if f["version"] not in {a["version"] for a in done}]
    late = [f for f in pending if f["version"] < top]
    if late:
        raise MigrationError("migration %04d is numbered below one already applied (%04d)" % (late[0]["version"], top))
    return done, pending


def migrate(params, directory=MIGRATIONS_DIR, log=print):
    """Apply every pending migration. Returns the list of versions applied."""
    con = connect(params)
    try:
        _done, pending = plan(con, directory)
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
