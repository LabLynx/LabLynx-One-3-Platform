# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 LabLynx, Inc.
"""Database access: a small connection pool and one transaction per unit of work.

Every statement is parameterized: SQL text is written in the code with :name markers and the
values travel separately. Nothing outside oap/ connects to LabLynx OAP database: applications reach
the data through the API.
"""
import datetime as dt
import json
import math
import queue
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager

import pg8000.converters
import pg8000.native as pgn

from . import lockwait

DatabaseError = pgn.DatabaseError
InterfaceError = pgn.InterfaceError


JSON_TYPES = (114, 3802)      # the database's type numbers for json and jsonb


def _whole(text):
    """A whole number, or its digits as text when it is past what Python turns into a number. Whatever a record holds, one
    value must not cost the read of the rest of it."""
    try:
        return int(text)
    except ValueError:
        return text


def _real(text):
    """A number with a fraction or an exponent, or its text when it is too large for a float to hold."""
    number = float(text)
    return text if math.isinf(number) else number


def read_json(text):
    """A stored JSON value as Python holds it. The default reader stops at a number too long for Python, part way through
    a row, and a value it read as infinity could not be answered."""
    return json.loads(text, parse_int=_whole, parse_float=_real)


def read_instant(text):
    """A timestamptz. The library's reader takes a third of the time of a long list. It stays for what this one cannot
    read, such as 'infinity' or a year BC."""
    try:
        return dt.datetime.fromisoformat(text)
    except ValueError:
        return pg8000.converters.timestamptz_in(text)


def pg_tool(params):
    """How pg_dump, pg_restore and psql reach the database the Platform's own connections reach: the arguments that name
    the server and the account, and the environment to run them in. Over the local socket, --host is the socket's folder
    and --port its number, as before; over TCP, the host and port, with the password in PGPASSWORD for the tool alone
    (never on its command line, where any account on the server could read it)."""
    import os
    env = {k: v for k, v in os.environ.items() if k != "PGPASSWORD"}
    if params.get("unix_sock"):
        folder, sock = os.path.split(params["unix_sock"])
        port = sock.rsplit(".", 1)[-1]
        args = ["--host=" + folder] + (["--port=" + port] if port.isdigit() else [])
    elif params.get("host"):
        args = ["--host=" + str(params["host"]), "--port=%d" % int(params.get("port") or 5432)]
        if params.get("password"):
            env["PGPASSWORD"] = params["password"]
        if params.get("_sslmode"):                # the link's TLS, as the Platform's own connections have it (F-007)
            env["PGSSLMODE"] = params["_sslmode"]
            if params.get("_sslrootcert"):
                env["PGSSLROOTCERT"] = params["_sslrootcert"]
    else:
        raise ValueError("the database settings name neither a socket nor a host")
    return args + ["--username=" + params["user"]], env


def connect(params):
    con = pgn.Connection(application_name="oap", **{k: v for k, v in params.items() if not k.startswith("_")})
    for oid in JSON_TYPES:
        con.register_in_adapter(oid, read_json)
    con.register_in_adapter(pg8000.converters.TIMESTAMPTZ, read_instant)
    con.run("SET TIME ZONE 'UTC'")
    con.run("SET search_path = oap, public")
    return con


# PREPARED ONCE PER CONNECTION. A statement with values was sent the unnamed way: parse, then
# describe, then bind and run, three round trips, and the statement's text worked over in Python and parsed and planned by
# the database every time (the record's row statement: 2.4 ms a call, 0.24 ms prepared). Now each connection prepares a
# statement the first time it meets its text and runs it by name after that: one round trip. The database plans it as
# it plans any prepared statement (plan_cache_mode auto: a plan for the values given, and a generic plan only once that
# is estimated to cost no more). The most kept on one connection is PREPARED_MOST; the least recently used goes first.
PREPARED_MOST = 400


def prepared(con, sql):
    """This connection's prepared statement for this SQL text, made the first time."""
    cache = getattr(con, "_oap_prepared", None)
    if cache is None:
        cache = con._oap_prepared = OrderedDict()
    ps = cache.get(sql)
    if ps is not None:
        cache.move_to_end(sql)
        return ps
    ps = con.prepare(sql)
    cache[sql] = ps
    while len(cache) > PREPARED_MOST:
        _sql, old = cache.popitem(last=False)
        try:
            old.close()
        except DatabaseError:
            pass
    return ps


def forget(con, sql):
    """Drop a statement from the connection's prepared statements (it is made again the next time it is run)."""
    cache = getattr(con, "_oap_prepared", None)
    if cache is not None:
        cache.pop(sql, None)


AUDIT_APPEND = "SELECT oap.audit_append(CAST(:p AS jsonb))"
AUDIT_APPEND_MANY = "SELECT oap.audit_append_many(CAST(:ps AS jsonb))"
_CHAIN_APPENDS = frozenset((AUDIT_APPEND, AUDIT_APPEND_MANY))


class Tx:
    """A transaction on one connection. Rows come back as dicts.

    AUDIT ROWS LAST. oap.audit_append chains every audit row under one
    site-wide lock (pg_advisory_xact_lock 7031001) that is held until the transaction ends. Written where the change is
    made, the lock was held through everything the write did afterwards (tags, identifiers, extra fields, the search
    text, reading the record back), so the whole site made one write at a time and the Platform's throughput was capped
    at 20 to 35 requests a second. A transaction opened by Pool.tx (defer_audit=True) therefore QUEUES its audit rows and
    appends them, in the order they were written, just before COMMIT: the same rows, in the same transaction (they commit
    or roll back with the change), chained under the same lock, which is now held for the append and the commit only.
    A statement that reads oap.audit_events or calls oap.audit_append directly appends the queue first, so the
    transaction always sees its own rows and keeps their order; a SAVEPOINT appends it first too, so ROLLBACK TO
    SAVEPOINT can drop exactly the rows queued after it, as the database drops the rest."""

    def __init__(self, con, defer_audit=False):
        self.con = con
        self.out_of_step = False
        self._audit = [] if defer_audit else None
        self._columns, self._count = None, -1
        self._chain_locked = False

    def _take_chain_lock(self):
        """The chain's lock, taken here before the transaction's first append so the wait for it alone is timed, and
        published as R107 (7)'s measurement (db/lockwait.py). The append takes the same lock again, which costs nothing
        once it is held."""
        self._chain_locked = True
        t0 = time.monotonic()
        self._exec(lockwait.TAKE)
        lockwait.WAITS.add(time.monotonic() - t0)

    def queue_audit(self, payload_json):
        """Queue one audit row (already JSON) to be appended before COMMIT. False when this transaction does not
        defer, so the caller appends it at once."""
        if self._audit is None:
            return False
        self._audit.append(payload_json)
        return True

    def flush_audit(self):
        """Append the queued audit rows, in order; the id of the last one, or None when nothing was queued."""
        last = None
        while self._audit:
            queued, self._audit = self._audit, []
            # The rows of one transaction in ONE statement. The first append takes the chain's site-wide lock and
            # it is held to COMMIT, so one round trip a row (each a wait for this process's other threads) was spent
            # with every other write on the site waiting; oap.audit_append_many (migration 0022) appends them in order.
            if len(queued) == 1:
                rows = self._exec(AUDIT_APPEND, p=queued[0])
            else:
                rows = self._exec(AUDIT_APPEND_MANY, ps="[" + ",".join(queued) + "]")
            last = rows[0][0] if rows else None
        return last

    def _before(self, sql):
        if not self._audit:
            return
        head = sql.lstrip()[:40].upper()
        if head.startswith("ROLLBACK TO"):
            self._audit = []          # queued after the last SAVEPOINT (which flushed): undone with the rest
        elif head.startswith("SAVEPOINT") or "audit_events" in sql or "audit_append" in sql:
            self.flush_audit()

    def _run(self, sql, **params):
        if self._audit:
            self._before(sql)
        return self._exec(sql, **params)

    def _exec(self, sql, **params):
        """One statement. The database's own refusal leaves the connection ready for the next. Anything else that stops
        one, such as a value that cannot be read, leaves the rest of the answer unread on the connection, and the next
        statement there would read it as its own, so that connection is never used again."""
        if sql in _CHAIN_APPENDS and not self._chain_locked:
            self._take_chain_lock()
        try:
            if not params:
                rows = self.con.run(sql)                 # no values: the simple protocol, one round trip already
                self._columns, self._count = self.con.columns, self.con.row_count
                return rows
            ps = prepared(self.con, sql)
            try:
                rows = ps.run(**params)
            except DatabaseError:
                forget(self.con, sql)                    # e.g. a plan the schema has since changed under: made again next time
                raise
            self._columns, self._count = ps.columns, ps._context.row_count
            return rows
        except DatabaseError:
            raise
        except Exception:
            self.out_of_step = True
            raise

    def all(self, sql, **params):
        rows = self._run(sql, **params)
        cols = [c["name"] for c in (self._columns or [])]
        return [dict(zip(cols, r)) for r in (rows or [])]

    def one(self, sql, **params):
        rows = self.all(sql, **params)
        return rows[0] if rows else None

    def val(self, sql, **params):
        rows = self._run(sql, **params)
        return rows[0][0] if rows else None

    def rows(self, sql, **params):
        """The rows as the database sent them, as lists."""
        return self._run(sql, **params)

    def run(self, sql, **params):
        self._run(sql, **params)
        return self._count

    def script(self, sql):
        """Several statements, simple-query protocol (migrations only)."""
        self.flush_audit() if self._audit else None
        self.con.execute_simple(sql)


def ident(name, allowed):
    """An identifier (table or column name) for SQL text, only from a closed list written in the
    code: a constant set, frozenset, tuple or dict, or a compiled pattern a name must fully match.
    Anything else raises before a statement is built. Values never go through here: they are
    always parameters, so no value can ever change the shape of a statement."""
    if not isinstance(name, str):
        raise ValueError("an SQL identifier must be text")
    ok = allowed.fullmatch(name) if hasattr(allowed, "fullmatch") else name in allowed
    if not ok:
        raise ValueError("refused SQL identifier %r: not in the closed list" % name[:40])
    return name


def sql_fragment(fn):
    """Marks a function that returns SQL text (or a tuple whose first item is SQL text). It does
    nothing at run time; tests/sqlcheck.py checks every return of such a function the way it
    checks the text handed to the database, and then trusts calls to it."""
    return fn


def jsonb(value):
    """A value for a :param::jsonb placeholder."""
    return None if value is None else json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class Pool:
    def __init__(self, params, size=10):
        self.params = params
        self.size = size
        self._idle = queue.LifoQueue()
        self._made = 0
        self._lock = threading.Lock()

    def _get(self):
        """A connection and whether it sat idle in the pool (True) or was made just now (False)."""
        try:
            return self._idle.get_nowait(), True
        except queue.Empty:
            pass
        with self._lock:
            if self._made < self.size:
                self._made += 1
                try:
                    return connect(self.params), False
                except Exception:
                    self._made -= 1
                    raise
        return self._idle.get(timeout=30), True

    def _begin(self, readonly, repeatable=False):
        """A connection with its transaction begun. A connection that sat idle may have been closed by the database
        meanwhile (a database restart under a running service, or the network cutting an idle connection), and only its
        first statement finds out. Nothing of the request has run on it yet, so it is dropped and the next one tried;
        a connection made just now that cannot begin is a real failure and goes up."""
        for _ in range(self.size + 1):
            con, reused = self._get()
            try:
                con.run(("BEGIN READ ONLY" if readonly else "BEGIN") + (" ISOLATION LEVEL REPEATABLE READ" if repeatable else ""))
                return con
            except (InterfaceError, OSError):
                self._put(con, broken=True)
                if not reused:
                    raise
        raise InterfaceError("no usable database connection")

    def _put(self, con, broken=False):
        if broken:
            try:
                con.close()
            except Exception:
                pass
            with self._lock:
                self._made -= 1
            return
        self._idle.put(con)

    @contextmanager
    def tx(self, readonly=False, repeatable=False):
        """repeatable=True: every statement sees one snapshot of the database (a consistent view, #103 R89 (1))."""
        con = self._begin(readonly, repeatable)
        broken = False
        try:
            tx = Tx(con, defer_audit=not readonly)
            try:
                yield tx
                tx.flush_audit()             # the audit rows last, so the chain's lock is held only to COMMIT
            except BaseException:
                broken = tx.out_of_step
                if not broken:
                    try:
                        con.run("ROLLBACK")
                    except Exception:
                        broken = True
                raise
            con.run("COMMIT")
        except (InterfaceError, OSError):
            broken = True
            raise
        finally:
            self._put(con, broken)

    def close(self):
        while True:
            try:
                self._idle.get_nowait().close()
            except queue.Empty:
                break
            except Exception:
                pass
        self._made = 0
